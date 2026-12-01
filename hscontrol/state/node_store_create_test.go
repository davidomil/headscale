package state

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateNodePersistsResolvedNameBeforePublishing(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	store.PutNode(createTestNode(1, 1, "user", "tablet"))
	n := createTestNode(0, 1, "user", "tablet")
	view, err := store.CreateNode(n, func(n *types.Node) error {
		assert.Equal(t, "tablet-1", n.GivenName)
		assert.Equal(t, 1, store.ListNodes().Len(), "uncommitted nodes must not be published")
		n.ID = 2
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, "tablet-1", view.GivenName())
}

func TestCreateExplicitNodeRejectsCollisionBeforeSave(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	store.PutNode(createTestNode(1, 1, "user", "tablet"))
	n := createTestNode(0, 1, "user", "tablet")
	n.GivenNameExplicit = true
	_, err := store.CreateNode(n, func(*types.Node) error { t.Error("collision must not allocate or save"); return nil })
	require.ErrorIs(t, err, ErrGivenNameTaken)
	require.Equal(t, 1, store.ListNodes().Len())
}

func TestCreateNodeFailureDoesNotPoisonFollowingWork(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	n := createTestNode(0, 1, "user", "tablet")
	n.GivenNameExplicit = true
	failure := errors.New("database rejected create")
	_, err := store.CreateNode(n, func(*types.Node) error { return failure })
	require.ErrorIs(t, err, failure)
	require.Zero(t, store.ListNodes().Len())
	view, err := store.CreateNode(n, func(n *types.Node) error { n.ID = 1; return nil })
	require.NoError(t, err)
	require.Equal(t, "tablet", view.GivenName())
	require.True(t, view.GivenNameExplicit())
}

func TestConcurrentExplicitCreatesHaveOnePersistedWinner(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	var saves atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			n := createTestNode(0, 1, "user", "tablet")
			n.GivenNameExplicit = true
			_, err := store.CreateNode(n, func(n *types.Node) error { saves.Add(1); n.ID = 1; return nil })
			if err != nil {
				require.ErrorIs(t, err, ErrGivenNameTaken)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, saves.Load())
	require.Equal(t, 1, store.ListNodes().Len())
}

func TestCreateFailureAndUnrelatedWriteCompleteInSameBatch(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	failure := errors.New("save failed")
	failed := work{op: create, node: createTestNode(0, 1, "user", "tablet"), save: func(*types.Node) error { return failure }, result: make(chan struct{}), nodeResult: make(chan types.NodeView, 1), errResult: make(chan error, 1)}
	following := work{op: put, nodeID: 7, node: createTestNode(7, 1, "user", "other"), result: make(chan struct{}), nodeResult: make(chan types.NodeView, 1)}
	store.applyBatch([]work{failed, following})
	require.ErrorIs(t, <-failed.errResult, failure)
	require.False(t, (<-failed.nodeResult).Valid())
	require.Equal(t, types.NodeID(7), (<-following.nodeResult).ID())
	for _, done := range []<-chan struct{}{failed.result, following.result} {
		select {
		case <-done:
		default:
			t.Fatal("every batch result must complete")
		}
	}
}

func TestAutomaticCreateCannotCommitOutsideExplicitNameReservation(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	entered := make(chan struct{})
	release := make(chan struct{})
	autoDone := make(chan error, 1)
	go func() {
		_, err := store.CreateNode(createTestNode(0, 1, "user", "tablet"), func(n *types.Node) error {
			close(entered)
			<-release
			n.ID = 1
			return nil
		})
		autoDone <- err
	}()
	<-entered
	explicit := createTestNode(0, 1, "user", "tablet")
	explicit.GivenNameExplicit = true
	explicitDone := make(chan error, 1)
	go func() {
		_, err := store.CreateNode(explicit, func(*types.Node) error { t.Error("occupied name must not save"); return nil })
		explicitDone <- err
	}()
	close(release)
	require.NoError(t, <-autoDone)
	require.ErrorIs(t, <-explicitDone, ErrGivenNameTaken)
	require.Equal(t, 1, store.ListNodes().Len())
}

func TestCreateExplicitNodeRejectsInvalidLabelBeforeSave(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	defer store.Stop()
	n := createTestNode(0, 1, "user", "invalid.name")
	n.GivenNameExplicit = true
	_, err := store.CreateNode(n, func(*types.Node) error { t.Error("invalid name must not allocate or save"); return nil })
	require.ErrorIs(t, err, ErrGivenNameInvalid)
	require.Zero(t, store.ListNodes().Len())
}

func TestCreateNodeRejectsStoppedStore(t *testing.T) {
	store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	store.Start()
	store.Stop()
	_, err := store.CreateNode(createTestNode(0, 1, "user", "tablet"), func(*types.Node) error { t.Error("stopped store must not save"); return nil })
	require.ErrorContains(t, err, "node store stopped")
}

func TestCreateNamesAreUniqueIgnoringDNSCase(t *testing.T) {
	for _, names := range [][2]string{{"Tablet", "tablet"}, {"tablet", "Tablet"}} {
		for _, explicitFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("first-%s-explicit-%t", names[0], explicitFirst), func(t *testing.T) {
				store := NewNodeStore(nil, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
				store.Start()
				defer store.Stop()
				first := createTestNode(0, 1, "user", names[0])
				first.GivenNameExplicit = explicitFirst
				_, err := store.CreateNode(first, func(n *types.Node) error { n.ID = 1; return nil })
				require.NoError(t, err)
				second := createTestNode(0, 1, "user", names[1])
				second.GivenNameExplicit = true
				_, err = store.CreateNode(second, func(n *types.Node) error { n.ID = 2; return nil })
				require.ErrorIs(t, err, ErrGivenNameTaken, "DNS labels must not differ only by case")
				second.GivenNameExplicit = false
				view, err := store.CreateNode(second, func(n *types.Node) error { n.ID = 2; return nil })
				require.NoError(t, err)
				require.Equal(t, names[1]+"-1", view.GivenName())
				_, err = store.SetGivenName(2, "TABLET")
				require.ErrorIs(t, err, ErrGivenNameTaken)
			})
		}
	}
}

func TestUncertainCreateBlocksLaterCreatesButNotExistingWork(t *testing.T) {
	store := NewNodeStore(types.Nodes{new(createTestNode(7, 1, "user", "existing"))}, allowAllPeersFunc, TestBatchSize, TestBatchTimeout)
	failed := work{op: create, node: createTestNode(0, 1, "user", "tablet"), save: func(*types.Node) error { return ErrNodeCreateUncertain }, result: make(chan struct{}), nodeResult: make(chan types.NodeView, 1), errResult: make(chan error, 1)}
	following := work{op: create, node: createTestNode(0, 1, "user", "other"), save: func(*types.Node) error {
		t.Error("uncertain commit must stop later creates in the same batch")
		return nil
	}, result: make(chan struct{}), nodeResult: make(chan types.NodeView, 1), errResult: make(chan error, 1)}
	update := work{op: updateMulti, multiUpdates: map[types.NodeID]UpdateNodeFunc{7: func(n *types.Node) { n.Hostname = "updated-existing" }}, result: make(chan struct{})}
	store.applyBatch([]work{failed, following, update})
	for _, w := range []work{failed, following} {
		require.ErrorIs(t, <-w.errResult, ErrNodeCreateUncertain)
		require.False(t, (<-w.nodeResult).Valid())
		select {
		case <-w.result:
		default:
			t.Fatal("uncertain creates must return their result")
		}
	}
	node, ok := store.GetNode(7)
	require.True(t, ok)
	require.Equal(t, "updated-existing", node.Hostname())
	require.Equal(t, 1, store.ListNodes().Len())
	select {
	case <-update.result:
	default:
		t.Fatal("existing updates must still complete")
	}
	store.Start()
	defer store.Stop()
	_, err := store.CreateNode(createTestNode(0, 1, "user", "later"), func(*types.Node) error { t.Error("latch must survive later batches"); return nil })
	require.ErrorIs(t, err, ErrNodeCreateUncertain)
}
