package state

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func pendingNamedRegistration(t *testing.T, s *State, owner types.UserID, machine key.MachinePublic) (types.AuthID, *types.AuthRequest, types.PendingRegistrationConfirmation) {
	t.Helper()
	id := types.MustAuthID()
	request := types.NewRegisterAuthRequest(&types.RegistrationData{MachineKey: machine, NodeKey: key.NewNode().Public(), Hostname: "localhost"})
	pending := types.PendingRegistrationConfirmation{UserID: uint(owner), CSRF: "confirmation-test-token"}
	request.SetPendingConfirmation(&pending)
	require.NoError(t, s.SetAuthCacheEntry(id, request))
	return id, request, pending
}

func TestConfirmedNamePersistsAcrossHostnameOscillationAndRestart(t *testing.T) {
	path, s, existingID := persistTestSetup(t)
	existing, _ := s.GetNodeByID(existingID)
	id, request, pending := pendingNamedRegistration(t, s, existing.TypedUserID(), key.NewMachine().Public())
	node, _, err := s.ConfirmNodeRegistration(id, request, pending, "travel-tablet")
	require.NoError(t, err)
	require.True(t, node.GivenNameExplicit())
	require.Equal(t, "localhost", node.Hostname())
	for _, hostname := range []string{"travel-tablet", "localhost"} {
		_, err = s.UpdateNodeFromMapRequest(node.ID(), tailcfg.MapRequest{NodeKey: node.NodeKey(), Hostinfo: &tailcfg.Hostinfo{Hostname: hostname}})
		require.NoError(t, err)
		latest, _ := s.GetNodeByID(node.ID())
		require.Equal(t, hostname, latest.Hostname())
		require.Equal(t, "travel-tablet", latest.GivenName())
	}
	require.NoError(t, s.Close())
	reopened := persistTestReopen(t, path)
	latest, ok := reopened.GetNodeByID(node.ID())
	require.True(t, ok)
	require.Equal(t, "travel-tablet", latest.GivenName())
	require.True(t, latest.GivenNameExplicit())
}

func TestConfirmationReauthPinsSameLegacyNameAndIdentity(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	require.False(t, before.GivenNameExplicit())
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), before.MachineKey())
	_, _, err := s.ConfirmNodeRegistration(authID, request, pending, "different-name")
	require.ErrorIs(t, err, ErrRegistrationNameChanged)
	require.False(t, request.IsFinished())
	after, _, err := s.ConfirmNodeRegistration(authID, request, pending, before.GivenName())
	require.NoError(t, err)
	require.Equal(t, before.ID(), after.ID())
	require.Equal(t, before.IPs(), after.IPs())
	require.Equal(t, before.TypedUserID(), after.TypedUserID())
	require.True(t, after.GivenNameExplicit())
	for _, hostname := range []string{before.GivenName(), "localhost"} {
		_, err = s.UpdateNodeFromMapRequest(id, tailcfg.MapRequest{NodeKey: after.NodeKey(), Hostinfo: &tailcfg.Hostinfo{Hostname: hostname}})
		require.NoError(t, err)
	}
	latest, _ := s.GetNodeByID(id)
	require.Equal(t, before.GivenName(), latest.GivenName())
}

func TestInvalidOrTakenConfirmationDoesNotPersistOrReleaseClient(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	for _, name := range []string{"", "invalid.name", strings.Repeat("a", 64), before.GivenName()} {
		_, _, err := s.ConfirmNodeRegistration(authID, request, pending, name)
		require.Error(t, err)
		require.False(t, request.IsFinished())
		cached, ok := s.GetAuthCacheEntry(authID)
		require.True(t, ok)
		require.Same(t, request, cached)
		nodes, err := s.db.ListNodes()
		require.NoError(t, err)
		require.Len(t, nodes, 1)
	}
}

func TestConfirmationRejectsChangedOwnerCSRFAndCacheIdentity(t *testing.T) {
	for _, change := range []string{"owner", "csrf", "expiry", "request", "finished", "not-registration"} {
		t.Run(change, func(t *testing.T) {
			_, s, id := persistTestSetup(t)
			defer s.Close()
			before, _ := s.GetNodeByID(id)
			authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
			switch change {
			case "owner":
				pending.UserID = s.CreateUserForTest("other-user").ID
			case "csrf":
				pending.CSRF = "different-token"
			case "expiry":
				pending.NodeExpiry = new(time.Now().Add(time.Hour))
			case "request":
				request = types.NewRegisterAuthRequest(request.RegistrationData())
			case "finished":
				request.FinishAuth(types.AuthVerdict{Err: errors.New("expired")})
			case "not-registration":
				authID = types.MustAuthID()
				other := types.NewSSHCheckAuthRequest(1, 2)
				require.NoError(t, s.SetAuthCacheEntry(authID, other))
			}
			_, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet")
			require.Error(t, err)
			if change == "owner" || change == "csrf" || change == "expiry" || change == "request" {
				require.ErrorIs(t, err, ErrRegistrationConfirmation)
			}
			require.Equal(t, 1, s.ListNodes().Len())
		})
	}
}

func TestConcurrentConfirmationConsumesOnce(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet"); results <- err })
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else {
			require.ErrorIs(t, err, db.ErrNodeNotFoundRegistrationCache)
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, 2, s.ListNodes().Len())
}

func TestConfirmedCreateDatabaseFailureLeavesSessionAndNoNode(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	failure := errors.New("test database failure")
	require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").Register("reject_new_node", func(tx *gorm.DB) {
		if tx.Statement.Table == "nodes" {
			tx.AddError(failure)
		}
	}))
	_, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet")
	require.ErrorIs(t, err, failure)
	require.False(t, request.IsFinished())
	require.Equal(t, 1, s.ListNodes().Len())
	rows, err := s.db.ListNodes()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.NoError(t, s.db.DB.Callback().Create().Remove("reject_new_node"))
	_, _, err = s.ConfirmNodeRegistration(authID, request, pending, "tablet")
	require.NoError(t, err)
}

func TestAdminRenamePinsNameAgainstLaterClientHostname(t *testing.T) {
	path, s, id := persistTestSetup(t)
	_, _, err := s.RenameNode(id, "admin-tablet")
	require.NoError(t, err)
	latest, _ := s.GetNodeByID(id)
	require.True(t, latest.GivenNameExplicit())
	for _, hostname := range []string{"admin-tablet", "localhost"} {
		_, err = s.UpdateNodeFromMapRequest(id, tailcfg.MapRequest{NodeKey: latest.NodeKey(), Hostinfo: &tailcfg.Hostinfo{Hostname: hostname}})
		require.NoError(t, err)
	}
	require.NoError(t, s.Close())
	reopened := persistTestReopen(t, path)
	after, _ := reopened.GetNodeByID(id)
	require.Equal(t, "admin-tablet", after.GivenName())
	require.True(t, after.GivenNameExplicit())
}

func TestUnconfirmedLegacyNodeKeepsAutomaticNameBehavior(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	require.False(t, before.GivenNameExplicit())
	_, err := s.UpdateNodeFromMapRequest(id, tailcfg.MapRequest{NodeKey: before.NodeKey(), Hostinfo: &tailcfg.Hostinfo{Hostname: "new-client-name"}})
	require.NoError(t, err)
	after, _ := s.GetNodeByID(id)
	require.Equal(t, "new-client-name", after.GivenName())
	require.False(t, after.GivenNameExplicit())
}

func TestConfirmationRejectsFQDNOverflowBeforeCreate(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	s.cfg.BaseDomain = strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)
	_, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet")
	require.ErrorIs(t, err, ErrGivenNameInvalid)
	require.False(t, request.IsFinished())
	require.Equal(t, 1, s.ListNodes().Len())
}

func TestAutomaticRegistrationsPersistUniqueNames(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	var wg sync.WaitGroup
	for range 8 {
		authID, _, _ := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
		wg.Go(func() {
			_, _, err := s.HandleNodeFromAuthPath(authID, before.TypedUserID(), nil, "cli")
			require.NoError(t, err)
		})
	}
	wg.Wait()
	rows, err := s.db.ListNodes()
	require.NoError(t, err)
	require.Len(t, rows, 9)
	names := make(map[string]bool)
	for _, row := range rows {
		require.False(t, names[row.GivenName], "persisted names must be unique")
		names[row.GivenName] = true
		view, ok := s.GetNodeByID(row.ID)
		require.True(t, ok)
		require.Equal(t, row.GivenName, view.GivenName())
	}
}

func TestFailedConfirmedCreateDoesNotExhaustSequentialPool(t *testing.T) {
	cfg := persistTestConfig(t.TempDir() + "/headscale.sqlite")
	prefix := netip.MustParsePrefix("100.64.0.0/30")
	cfg.PrefixV4 = &prefix
	cfg.PrefixV6 = nil
	s, err := NewState(cfg)
	require.NoError(t, err)
	defer s.Close()
	user := s.CreateUserForTest("allocation-user")
	firstID, firstRequest, firstPending := pendingNamedRegistration(t, s, types.UserID(user.ID), key.NewMachine().Public())
	first, _, err := s.ConfirmNodeRegistration(firstID, firstRequest, firstPending, "first-tablet")
	require.NoError(t, err)
	secondID, secondRequest, secondPending := pendingNamedRegistration(t, s, types.UserID(user.ID), key.NewMachine().Public())
	_, _, err = s.ConfirmNodeRegistration(secondID, secondRequest, secondPending, "first-tablet")
	require.ErrorIs(t, err, ErrGivenNameTaken)
	_, _, err = s.ConfirmNodeRegistration(secondID, secondRequest, secondPending, "invalid.name")
	require.ErrorIs(t, err, ErrGivenNameInvalid)
	failure := errors.New("reject second node")
	require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").Register("reject_second_node", func(tx *gorm.DB) {
		if tx.Statement.Table == "nodes" {
			tx.AddError(failure)
		}
	}))
	_, _, err = s.ConfirmNodeRegistration(secondID, secondRequest, secondPending, "second-tablet")
	require.ErrorIs(t, err, failure)
	require.False(t, secondRequest.IsFinished())
	require.NoError(t, s.db.DB.Callback().Create().Remove("reject_second_node"))
	second, _, err := s.ConfirmNodeRegistration(secondID, secondRequest, secondPending, "second-tablet")
	require.NoError(t, err, "a failed save must not consume the only remaining IP")
	require.NotEqual(t, first.IPv4().Get(), second.IPv4().Get(), "the live node's address must never be reused")
	require.Equal(t, 2, s.ListNodes().Len())
}

func TestConfirmationDoesNotReleasePollingClientBeforeNamedCommit(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").Register("hold_named_create", func(tx *gorm.DB) {
		if tx.Statement.Table == "nodes" {
			close(entered)
			<-release
		}
	}))
	result := make(chan error, 1)
	go func() { _, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet"); result <- err }()
	<-entered
	require.False(t, request.IsFinished())
	require.Equal(t, 1, s.ListNodes().Len(), "uncommitted node must not be visible")
	select {
	case <-request.WaitForAuth():
		t.Error("the polling client must remain pending until commit")
	default:
	}
	unblock()
	require.NoError(t, <-result)
	verdict := <-request.WaitForAuth()
	require.Equal(t, "tablet", verdict.Node.GivenName())
	require.True(t, verdict.Node.GivenNameExplicit())
	require.Equal(t, before.TypedUserID(), verdict.Node.TypedUserID())
}

func TestConfirmationRechecksReplacedAuthorizationUnderMachineLock(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	machine := key.NewMachine().Public()
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), machine)
	unlock := s.lockRegistration(machine)
	result := make(chan error, 1)
	go func() { _, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet"); result <- err }()
	replacement := pending
	replacement.CSRF = "new-authorization"
	request.SetPendingConfirmation(&replacement)
	unlock()
	require.ErrorIs(t, <-result, ErrRegistrationConfirmation)
	require.False(t, request.IsFinished())
	require.Equal(t, 1, s.ListNodes().Len())
	request.SetPendingConfirmation(&pending)
	_, _, err := s.ConfirmNodeRegistration(authID, request, pending, "tablet")
	require.NoError(t, err)
}

func TestConfirmationAcceptsClonedNonNilTokenExpiry(t *testing.T) {
	_, s, id := persistTestSetup(t)
	defer s.Close()
	before, _ := s.GetNodeByID(id)
	authID, request, pending := pendingNamedRegistration(t, s, before.TypedUserID(), key.NewMachine().Public())
	expiry := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	pending.NodeExpiry = new(expiry)
	request.SetPendingConfirmation(&pending)
	snapshot := request.PendingConfirmation()
	node, _, err := s.ConfirmNodeRegistration(authID, request, *snapshot, "tablet")
	require.NoError(t, err)
	require.Equal(t, expiry, node.Expiry().Get())
	require.True(t, request.IsFinished())
}
