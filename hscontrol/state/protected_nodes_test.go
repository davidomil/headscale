package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func protectedTestNode() *types.Node {
	owner := uint(7)
	return &types.Node{ID: 2, UserID: &owner, MachineKey: key.NewMachine().Public(), NodeKey: key.NewNode().Public(),
		IPv4: new(netip.MustParseAddr("100.100.50.2")), IPv6: new(netip.MustParseAddr("fd7a:115c:a1e0:1234::2"))}
}

func protectedTestBinding(n *types.Node) protectedBinding {
	digest := sha256.Sum256([]byte(n.MachineKey.String()))
	b := protectedBinding{NodeID: n.ID, OwnerID: n.TypedUserID(), MachineKeySHA256: hex.EncodeToString(digest[:])}
	for _, ip := range n.IPs() {
		b.IPs = append(b.IPs, ip.String())
	}
	return b
}

func protectedTestJSON(t *testing.T, bindings ...protectedBinding) []byte {
	t.Helper()
	if bindings == nil {
		bindings = []protectedBinding{}
	}
	raw, err := json.Marshal(map[string]any{"version": 1, "nodes": bindings})
	require.NoError(t, err)
	return raw
}

func protectedTestRegistry(t *testing.T, n *types.Node) *protectedNodes {
	t.Helper()
	p, err := parseProtectedNodes(protectedTestJSON(t, protectedTestBinding(n)))
	require.NoError(t, err)
	return p
}

func protectedTestFile(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "protected.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

func protectedTestState(t *testing.T) (*State, types.NodeView) {
	t.Helper()
	t.Setenv(protectedNodesEnv, "")
	require.NoError(t, os.Unsetenv(protectedNodesEnv))
	dbPath, s, id := persistTestSetup(t)
	t.Cleanup(func() { _ = s.Close() })
	n, ok := s.GetNodeByID(id)
	require.True(t, ok)
	t.Setenv(protectedNodesEnv, protectedTestFile(t, protectedTestJSON(t, protectedTestBinding(n.AsStruct()))))
	rows, err := s.db.ListNodes()
	require.NoError(t, err)
	s.protectedNodes, err = loadProtectedNodes(persistTestConfig(dbPath), rows)
	require.NoError(t, err)
	return s, n
}

func assertProtectedUnchanged(t *testing.T, s *State, before types.NodeView) {
	t.Helper()
	current, ok := s.GetNodeByID(before.ID())
	require.True(t, ok)
	require.Equal(t, before.AsStruct(), current.AsStruct(), "rejection must precede in-memory publication")
	rows, err := s.db.ListNodes(before.ID())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, before.MachineKey(), rows[0].MachineKey)
	require.Equal(t, before.NodeKey(), rows[0].NodeKey)
	require.Equal(t, before.TypedUserID(), rows[0].TypedUserID())
	require.Equal(t, before.IPs(), rows[0].IPs())
	require.Empty(t, rows[0].Tags)
	require.False(t, rows[0].IsEphemeral())
}

func TestProtectedRegistryStrictSchema(t *testing.T) {
	b := protectedTestBinding(protectedTestNode())
	raw := protectedTestJSON(t, b)
	require.NotContains(t, string(raw), "mkey:")
	require.NotContains(t, string(raw), "nodekey:")
	require.NotContains(t, string(raw), "authkey")
	bad := map[string][]byte{
		"empty": nil, "malformed": []byte(`{"version":`), "null": []byte(`null`),
		"version": []byte(`{"version":2,"nodes":[]}`), "missing-version": []byte(`{"nodes":[]}`),
		"missing-nodes": []byte(`{"version":1}`), "null-nodes": []byte(`{"version":1,"nodes":null}`),
		"unknown-field":      []byte(strings.Replace(string(raw), `"version":1`, `"unknown":true,"version":1`, 1)),
		"unknown-node-field": []byte(strings.Replace(string(raw), `"nodeId":2`, `"unknown":true,"nodeId":2`, 1)),
		"duplicate-root":     []byte(`{"version":1,"version":1,"nodes":[]}`),
		"duplicate-node":     []byte(strings.Replace(string(raw), `"nodeId":2`, `"nodeId":2,"nodeId":2`, 1)),
		"string-id":          []byte(strings.Replace(string(raw), `"nodeId":2`, `"nodeId":"2"`, 1)),
		"negative-id":        []byte(strings.Replace(string(raw), `"nodeId":2`, `"nodeId":-2`, 1)),
		"float-id":           []byte(strings.Replace(string(raw), `"nodeId":2`, `"nodeId":2.0`, 1)),
		"trailing":           append(append([]byte{}, raw...), []byte(` {}`)...), "oversized": []byte(strings.Repeat(" ", protectedNodesMaxBytes+1)),
	}
	changes := map[string]func(*protectedBinding){
		"zero-node":    func(b *protectedBinding) { b.NodeID = 0 },
		"zero-owner":   func(b *protectedBinding) { b.OwnerID = 0 },
		"upper-hash":   func(b *protectedBinding) { b.MachineKeySHA256 = strings.Repeat("A", 64) },
		"short-hash":   func(b *protectedBinding) { b.MachineKeySHA256 = "12" },
		"nonhex-hash":  func(b *protectedBinding) { b.MachineKeySHA256 = strings.Repeat("z", 64) },
		"empty-ips":    func(b *protectedBinding) { b.IPs = nil },
		"duplicate-ip": func(b *protectedBinding) { b.IPs = []string{"100.100.50.2", "100.100.50.2"} },
		"same-family":  func(b *protectedBinding) { b.IPs = []string{"100.100.50.2", "100.100.50.3"} },
		"invalid-ip":   func(b *protectedBinding) { b.IPs = []string{"bad"} },
		"upper-ip":     func(b *protectedBinding) { b.IPs = []string{"fd7a:115c:A1E0:1234::2"} },
		"expanded-ip":  func(b *protectedBinding) { b.IPs = []string{"fd7a:115c:a1e0:1234:0:0:0:2"} },
		"zoned-ip":     func(b *protectedBinding) { b.IPs = []string{"fe80::1%eth0"} },
		"mapped-ip":    func(b *protectedBinding) { b.IPs = []string{"::ffff:100.100.50.2"} },
	}
	for name, change := range changes {
		candidate := b
		change(&candidate)
		bad[name] = protectedTestJSON(t, candidate)
	}
	bad["duplicate-id"] = protectedTestJSON(t, b, b)
	other := b
	other.NodeID++
	bad["cross-node-ip"] = protectedTestJSON(t, b, other)
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := parseProtectedNodes(raw)
			require.ErrorIs(t, err, ErrProtectedNodesConfig)
		})
	}
	other.IPs = []string{"100.100.50.3"}
	p, err := parseProtectedNodes(protectedTestJSON(t, b, other))
	require.NoError(t, err)
	require.Len(t, p.byID, 2, "owner may repeat across individually protected devices")
}

func TestProtectedConfiguredRegistryNeverFallsBack(t *testing.T) {
	t.Setenv(protectedNodesEnv, "")
	_, err := loadProtectedNodes(&types.Config{}, nil)
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	path := protectedTestFile(t, []byte(`{}`))
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(path, link))
	for _, value := range []string{filepath.Join(t.TempDir(), "missing"), "relative.json", t.TempDir(), link, path} {
		t.Setenv(protectedNodesEnv, value)
		_, err = loadProtectedNodes(&types.Config{}, nil)
		require.ErrorIs(t, err, ErrProtectedNodesConfig)
	}
	t.Setenv(protectedNodesEnv, protectedTestFile(t, []byte(`{"version":1,"nodes":[]}`)))
	enabled, err := loadProtectedNodes(&types.Config{}, nil)
	require.NoError(t, err)
	require.NotNil(t, enabled)
	require.Empty(t, enabled.byID)
	require.NoError(t, enabled.denyBackfill())
	require.NoError(t, os.Unsetenv(protectedNodesEnv))
	disabled, err := loadProtectedNodes(nil, nil)
	require.NoError(t, err)
	require.Nil(t, disabled)
	require.NoError(t, disabled.validateNode(types.NodeView{}))
	require.NoError(t, disabled.denyDelete(1))
	require.NoError(t, disabled.denyTags(1))
	require.NoError(t, disabled.denyBackfill())
}

func TestProtectedStartupChecksAllRowsAndConfiguredPrefixes(t *testing.T) {
	n := protectedTestNode()
	path := protectedTestFile(t, protectedTestJSON(t, protectedTestBinding(n)))
	t.Setenv(protectedNodesEnv, path)
	cfg := persistTestConfig(filepath.Join(t.TempDir(), "unused.db"))
	_, err := loadProtectedNodes(cfg, types.Nodes{n})
	require.NoError(t, err)
	changes := map[string]func(*types.Node){"owner": func(n *types.Node) { n.UserID = new(uint(9)) },
		"machine":           func(n *types.Node) { n.MachineKey = key.NewMachine().Public() },
		"tags":              func(n *types.Node) { n.Tags = []string{"tag:server"} },
		"ephemeral":         func(n *types.Node) { n.AuthKey = &types.PreAuthKey{Ephemeral: true} },
		"address":           func(n *types.Node) { n.IPv4 = new(netip.MustParseAddr("100.100.50.3")) },
		"missing-family":    func(n *types.Node) { n.IPv6 = nil },
		"duplicate-live-ip": func(n *types.Node) { n.IPv6 = new(*n.IPv4) },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			candidate := n.Clone()
			change(candidate)
			_, err := loadProtectedNodes(cfg, types.Nodes{candidate})
			require.ErrorIs(t, err, ErrProtectedNodesConfig)
		})
	}
	_, err = loadProtectedNodes(cfg, nil)
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	duplicate := n.Clone()
	duplicate.ID++
	_, err = loadProtectedNodes(cfg, types.Nodes{n, duplicate})
	require.ErrorIs(t, err, ErrProtectedNodesConfig)
	for _, family := range []string{"v4", "v6", "outside"} {
		current := *cfg
		switch family {
		case "v4":
			current.PrefixV4 = nil
		case "v6":
			current.PrefixV6 = nil
		case "outside":
			current.PrefixV4 = new(netip.MustParsePrefix("100.100.52.0/24"))
		}
		_, err = loadProtectedNodes(&current, types.Nodes{n})
		require.ErrorIs(t, err, ErrProtectedNodesConfig)
	}
	p, err := loadProtectedNodes(cfg, types.Nodes{n})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte(`{"version":1,"nodes":[]}`), 0o600))
	require.ErrorIs(t, p.denyDelete(n.ID), ErrProtectedNode, "file editing never changes a running immutable guard")
}

func TestProtectedCandidateAllowsKeyRotationAndRejectsAddressClaims(t *testing.T) {
	n := protectedTestNode()
	p := protectedTestRegistry(t, n)
	candidate := n.Clone()
	candidate.NodeKey = key.NewNode().Public()
	candidate.GivenName = "renamed"
	candidate.Expiry = new(time.Now().Add(time.Hour))
	require.NoError(t, p.validateNode(candidate.View()))
	candidate.ID++
	require.ErrorIs(t, p.validateNode(candidate.View()), ErrProtectedNode)
	candidate.IPv4 = new(netip.MustParseAddr("100.100.50.3"))
	candidate.IPv6 = nil
	require.NoError(t, p.validateNode(candidate.View()))
	require.ErrorIs(t, p.validateNode(types.NodeView{}), ErrProtectedNode)
	require.ErrorIs(t, p.denyDelete(n.ID), ErrProtectedNode)
	require.ErrorIs(t, p.denyTags(n.ID), ErrProtectedNode)
	require.NoError(t, p.denyDelete(999))
	require.NoError(t, p.denyTags(999))
	require.ErrorIs(t, p.denyBackfill(), ErrProtectedNode)
}

func TestProtectedReauthRequiresSamePersonalNonEphemeralOwner(t *testing.T) {
	n := protectedTestNode()
	p := protectedTestRegistry(t, n)
	require.NoError(t, p.validateBrowserReauth(n.View(), n.TypedUserID(), nil))
	require.ErrorIs(t, p.validateBrowserReauth(n.View(), 999, nil), ErrProtectedNode)
	require.ErrorIs(t, p.validateBrowserReauth(n.View(), n.TypedUserID(), []string{"tag:server"}), ErrProtectedNode)
	owner := &types.User{}
	owner.ID = uint(n.TypedUserID())
	pak := &types.PreAuthKey{User: owner}
	require.NoError(t, p.validatePreauth(n.View(), pak))
	pak.Ephemeral = true
	require.ErrorIs(t, p.validatePreauth(n.View(), pak), ErrProtectedNode)
	pak.Ephemeral = false
	pak.Tags = []string{"tag:server"}
	require.ErrorIs(t, p.validatePreauth(n.View(), pak), ErrProtectedNode)
	pak.Tags = nil
	pak.User = nil
	require.ErrorIs(t, p.validatePreauth(n.View(), pak), ErrProtectedNode)
	require.ErrorIs(t, p.validatePreauth(n.View(), nil), ErrProtectedNode)
}

func TestProtectedRoutesRejectForeignDeviceClaimsAndPreserveExitRoutes(t *testing.T) {
	n := protectedTestNode()
	p := protectedTestRegistry(t, n)
	for _, text := range []string{"100.100.50.2/32", "100.64.0.0/10", "fd7a:115c:a1e0:1234::2/128", "fd7a:115c:a1e0::/48"} {
		route := netip.MustParsePrefix(text)
		require.ErrorIs(t, p.validateRoutes(999, []netip.Prefix{route}), ErrProtectedNode)
		require.NoError(t, p.validateRoutes(n.ID, []netip.Prefix{route}))
	}
	require.NoError(t, p.validateRoutes(999, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix("192.0.2.0/24")}))
	foreign := n.Clone()
	foreign.ID++
	foreign.IPv4 = new(netip.MustParseAddr("100.100.50.3"))
	foreign.IPv6 = nil
	foreign.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("100.100.50.2/32")}
	require.ErrorIs(t, p.validateNode(foreign.View()), ErrProtectedNode)
}

func TestProtectedStateDeleteTagBackfillRejectedBeforeMutation(t *testing.T) {
	s, before := protectedTestState(t)
	changes, err := s.DeleteNode(before)
	require.ErrorIs(t, err, ErrProtectedNode)
	require.Empty(t, changes)
	assertProtectedUnchanged(t, s, before)
	_, _, err = s.SetNodeTags(before.ID(), []string{"tag:any"})
	require.ErrorIs(t, err, ErrProtectedNode)
	assertProtectedUnchanged(t, s, before)
	_, err = s.BackfillNodeIPs()
	require.ErrorIs(t, err, ErrProtectedNode)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateSaveRejectsBeforePublication(t *testing.T) {
	s, before := protectedTestState(t)
	changed := before.AsStruct()
	changed.MachineKey = key.NewMachine().Public()
	_, _, err := s.SaveNode(changed.View())
	require.ErrorIs(t, err, ErrProtectedNode)
	assertProtectedUnchanged(t, s, before)
	changed = before.AsStruct()
	changed.ID++
	_, _, err = s.SaveNode(changed.View())
	require.ErrorIs(t, err, ErrProtectedNode)
	_, exists := s.GetNodeByID(changed.ID)
	require.False(t, exists)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateBrowserTagDeniedButKeyRotationAllowed(t *testing.T) {
	s, before := protectedTestState(t)
	params := authNodeUpdateParams{ExistingNode: before, User: before.User().AsStruct(), Hostname: "protected-device", RegData: &types.RegistrationData{MachineKey: before.MachineKey(), NodeKey: key.NewNode().Public(), Hostname: "protected-device", Hostinfo: &tailcfg.Hostinfo{Hostname: "protected-device", RequestTags: []string{"tag:any"}}}}
	_, _, err := s.applyAuthNodeUpdate(params)
	require.ErrorIs(t, err, ErrProtectedNode)
	assertProtectedUnchanged(t, s, before)
	params.RegData.Hostinfo.RequestTags = nil
	updated, _, err := s.applyAuthNodeUpdate(params)
	require.NoError(t, err)
	require.Equal(t, before.ID(), updated.ID())
	require.Equal(t, before.TypedUserID(), updated.TypedUserID())
	require.Equal(t, before.IPs(), updated.IPs())
	require.Equal(t, params.RegData.NodeKey, updated.NodeKey())
	require.NoError(t, s.protectedNodes.validateNode(updated))
}

func TestProtectedStatePreauthConversionsRejectedBeforeMutation(t *testing.T) {
	s, before := protectedTestState(t)
	for _, kind := range []string{"ephemeral", "tagged"} {
		t.Run(kind, func(t *testing.T) {
			var tags []string
			if kind == "tagged" {
				tags = []string{"tag:server"}
			}
			pak, err := s.CreatePreAuthKey(new(before.TypedUserID()), false, kind == "ephemeral", nil, tags)
			require.NoError(t, err)
			_, _, err = s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{Auth: &tailcfg.RegisterResponseAuth{AuthKey: pak.Key}, NodeKey: key.NewNode().Public(), Hostinfo: &tailcfg.Hostinfo{Hostname: "protected-device"}}, before.MachineKey())
			require.ErrorIs(t, err, ErrProtectedNode)
			assertProtectedUnchanged(t, s, before)
			stored, err := s.GetPreAuthKey(pak.Key)
			require.NoError(t, err)
			require.False(t, stored.Used)
		})
	}
}

func TestProtectedStateDifferentUserGetsNewIdentityAndAddress(t *testing.T) {
	s, before := protectedTestState(t)
	other := s.CreateUserForTest("another-person")
	pak, err := s.CreatePreAuthKey(other.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	joined, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{Auth: &tailcfg.RegisterResponseAuth{AuthKey: pak.Key}, NodeKey: key.NewNode().Public(), Hostinfo: &tailcfg.Hostinfo{Hostname: "another-device"}}, before.MachineKey())
	require.NoError(t, err)
	require.NotEqual(t, before.ID(), joined.ID())
	require.NotEqual(t, before.IPs(), joined.IPs())
	require.EqualValues(t, other.ID, joined.TypedUserID())
	require.False(t, joined.IsTagged())
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStateFreshConstructionRetainsBindingAndExpiry(t *testing.T) {
	t.Setenv(protectedNodesEnv, "")
	require.NoError(t, os.Unsetenv(protectedNodesEnv))
	dbPath, original, id := persistTestSetup(t)
	before, ok := original.GetNodeByID(id)
	require.True(t, ok)
	_, err := original.SetPolicyInDB(`{"grants":[]}`)
	require.NoError(t, err)
	t.Setenv(protectedNodesEnv, protectedTestFile(t, protectedTestJSON(t, protectedTestBinding(before.AsStruct()))))
	require.NoError(t, original.Close())
	restarted, err := NewState(persistTestConfig(dbPath))
	require.NoError(t, err)
	t.Cleanup(func() { _ = restarted.Close() })
	require.NotNil(t, restarted.protectedNodes)
	loaded, ok := restarted.GetNodeByID(id)
	require.True(t, ok)
	_, err = restarted.DeleteNode(loaded)
	require.ErrorIs(t, err, ErrProtectedNode)
	expired, _, err := restarted.SetNodeExpiry(id, new(time.Now().Add(-time.Minute)))
	require.NoError(t, err)
	require.True(t, expired.IsExpired())
	require.Equal(t, before.IPs(), expired.IPs())
	_, err = restarted.DeleteNode(expired)
	require.ErrorIs(t, err, ErrProtectedNode)
}

func TestProtectedStateRouteApprovalRejectsBeforePublicationAndKeepsExit(t *testing.T) {
	s, before := protectedTestState(t)
	other := s.CreateUserForTest("route-person")
	pak, err := s.CreatePreAuthKey(other.TypedID(), false, false, nil, nil)
	require.NoError(t, err)
	router, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{Auth: &tailcfg.RegisterResponseAuth{AuthKey: pak.Key}, NodeKey: key.NewNode().Public(), Hostinfo: &tailcfg.Hostinfo{Hostname: "router"}}, key.NewMachine().Public())
	require.NoError(t, err)
	_, _, err = s.SetApprovedRoutes(router.ID(), []netip.Prefix{netip.PrefixFrom(before.IPv4().Get(), 32)})
	require.ErrorIs(t, err, ErrProtectedNode)
	unchanged, ok := s.GetNodeByID(router.ID())
	require.True(t, ok)
	require.Empty(t, unchanged.ApprovedRoutes().AsSlice())
	rows, err := s.db.ListNodes(router.ID())
	require.NoError(t, err)
	require.Empty(t, rows[0].ApprovedRoutes)
	exit, _, err := s.SetApprovedRoutes(router.ID(), []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	require.NoError(t, err)
	require.Len(t, exit.ApprovedRoutes().AsSlice(), 2)
	assertProtectedUnchanged(t, s, before)
}

func TestProtectedStatePersonalPreauthKeyRotationAllowed(t *testing.T) {
	s, before := protectedTestState(t)
	pak, err := s.CreatePreAuthKey(new(before.TypedUserID()), false, false, nil, nil)
	require.NoError(t, err)
	nextKey := key.NewNode().Public()
	updated, _, err := s.HandleNodeFromPreAuthKey(tailcfg.RegisterRequest{Auth: &tailcfg.RegisterResponseAuth{AuthKey: pak.Key}, NodeKey: nextKey, Hostinfo: &tailcfg.Hostinfo{Hostname: "protected-personal"}}, before.MachineKey())
	require.NoError(t, err)
	require.Equal(t, before.ID(), updated.ID())
	require.Equal(t, before.TypedUserID(), updated.TypedUserID())
	require.Equal(t, before.IPs(), updated.IPs())
	require.Equal(t, nextKey, updated.NodeKey())
	require.False(t, updated.IsEphemeral())
	require.False(t, updated.IsTagged())
	require.NoError(t, s.protectedNodes.validateNode(updated))
}
