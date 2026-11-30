package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

const unboundStaticGrant = `{"grants":[{"src":["100.100.50.250/32"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`

func TestProtectedStatePolicyRejectionPreservesRuntime(t *testing.T) {
	s, before := protectedTestState(t)
	_, err := s.SetPolicy([]byte(`{"grants":[]}`))
	require.NoError(t, err)
	previous, _ := s.polMan.Filter()
	_, err = s.SetPolicy([]byte(unboundStaticGrant))
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	current, _ := s.polMan.Filter()
	require.Equal(t, previous, current)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateFileReloadRejectionPreservesRuntime(t *testing.T) {
	s, before := protectedTestState(t)
	_, err := s.SetPolicy([]byte(`{"grants":[]}`))
	require.NoError(t, err)
	previous, _ := s.polMan.Filter()
	path := filepath.Join(t.TempDir(), "policy.hujson")
	require.NoError(t, os.WriteFile(path, []byte(unboundStaticGrant), 0600))
	s.cfg.Policy = types.PolicyConfig{Mode: types.PolicyModeFile, Path: path}
	_, err = s.ReloadPolicy()
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	current, _ := s.polMan.Filter()
	require.Equal(t, previous, current)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateDatabasePolicyRejectedBeforePersistence(t *testing.T) {
	s, before := protectedTestState(t)
	_, err := s.SetPolicyInDB(`{"grants":[]}`)
	require.NoError(t, err)
	previous, err := s.GetPolicy()
	require.NoError(t, err)
	_, err = s.SetPolicyInDB(unboundStaticGrant)
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	current, err := s.GetPolicy()
	require.NoError(t, err)
	require.Equal(t, previous, current)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateStartupRejectsUnboundPolicy(t *testing.T) {
	t.Setenv(protectedNodesEnv, "")
	require.NoError(t, os.Unsetenv(protectedNodesEnv))
	path, original, id := persistTestSetup(t)
	node, ok := original.GetNodeByID(id)
	require.True(t, ok)
	_, err := original.SetPolicyInDB(unboundStaticGrant)
	require.NoError(t, err)
	require.NoError(t, original.Close())
	t.Setenv(protectedNodesEnv, protectedTestFile(t, protectedTestJSON(t, protectedTestBinding(node.AsStruct()))))
	restarted, err := NewState(persistTestConfig(path))
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	require.Nil(t, restarted)
}
