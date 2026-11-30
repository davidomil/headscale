package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/juanfont/headscale/hscontrol/types"
)

const protectedNodesEnv = "HEADSCALE_PROTECTED_NODES_FILE"
const protectedNodesMaxBytes = 64 * 1024

var (
	ErrProtectedNode        = errors.New("protected personal device: revoke LAN access and release its protected binding before changing its lifecycle")
	ErrProtectedNodesConfig = errors.New("invalid protected-node registry")
)

type protectedBinding struct {
	NodeID           types.NodeID `json:"nodeId"`
	OwnerID          types.UserID `json:"ownerId"`
	MachineKeySHA256 string       `json:"machineKeySha256"`
	IPs              []string     `json:"ips"`
}

// protectedNodes is loaded once. No request can edit or release a binding.
// Its checks are pure: they acquire no locks and perform no filesystem I/O.
// NodeKey is deliberately absent: authenticated key rotation is not a new device.
// The pinned server identifies a device by its MachineKey, not physical hardware.
type protectedNodes struct {
	byID map[types.NodeID]protectedBinding
	byIP map[netip.Addr]types.NodeID
}

func registryError(reason string) error {
	return fmt.Errorf("%w: %s", ErrProtectedNodesConfig, reason)
}

// loadProtectedNodes distinguishes an unconfigured feature from a broken
// configured registry. An explicit empty nodes list remains an enabled registry.
func loadProtectedNodes(cfg *types.Config, nodes types.Nodes) (*protectedNodes, error) {
	path, configured := os.LookupEnv(protectedNodesEnv)
	if !configured {
		return nil, nil
	}
	if path == "" || !filepath.IsAbs(path) || cfg == nil {
		return nil, registryError("an explicit absolute registry path and configuration are required")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > protectedNodesMaxBytes {
		return nil, registryError("registry must be a readable regular file within the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, registryError("registry cannot be opened")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, protectedNodesMaxBytes+1))
	if err != nil || len(raw) > protectedNodesMaxBytes {
		return nil, registryError("registry cannot be read within the size limit")
	}
	protected, err := parseProtectedNodes(raw)
	if err != nil {
		return nil, err
	}
	for _, binding := range protected.byID {
		for _, text := range binding.IPs {
			ip := netip.MustParseAddr(text)
			prefix := cfg.PrefixV6
			if ip.Is4() {
				prefix = cfg.PrefixV4
			}
			if prefix == nil || !prefix.Contains(ip) {
				return nil, registryError("protected address is outside the configured family or prefix")
			}
		}
	}
	seen := make(map[types.NodeID]bool, len(nodes))
	for _, node := range nodes {
		if node == nil || seen[node.ID] {
			return nil, registryError("invalid or duplicate node row")
		}
		seen[node.ID] = true
		if err := protected.validateNode(node.View()); err != nil {
			return nil, fmt.Errorf("%w: stored node conflicts with a protected binding", ErrProtectedNodesConfig)
		}
	}
	for id := range protected.byID {
		if !seen[id] {
			return nil, registryError("a protected node is missing from the database")
		}
	}
	return protected, nil
}

func parseProtectedNodes(raw []byte) (*protectedNodes, error) {
	if len(raw) > protectedNodesMaxBytes || uniqueJSONValue(json.NewDecoder(bytes.NewReader(raw))) != nil {
		return nil, registryError("registry JSON is malformed or has duplicate fields")
	}
	var document struct {
		Version int                 `json:"version"`
		Nodes   *[]protectedBinding `json:"nodes"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || document.Version != 1 || document.Nodes == nil {
		return nil, registryError("schema version 1 and an explicit nodes list are required")
	}
	var trailing any
	if !errors.Is(decoder.Decode(&trailing), io.EOF) {
		return nil, registryError("registry must contain exactly one JSON document")
	}
	protected := &protectedNodes{byID: make(map[types.NodeID]protectedBinding), byIP: make(map[netip.Addr]types.NodeID)}
	for _, binding := range *document.Nodes {
		if binding.NodeID == 0 || binding.OwnerID == 0 || len(binding.IPs) == 0 || len(binding.IPs) > 2 {
			return nil, registryError("positive node and owner IDs and one or two addresses are required")
		}
		if _, exists := protected.byID[binding.NodeID]; exists {
			return nil, registryError("node IDs must be unique")
		}
		digest, err := hex.DecodeString(binding.MachineKeySHA256)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != binding.MachineKeySHA256 {
			return nil, registryError("machine key fingerprint must be 64 lowercase hexadecimal characters")
		}
		families := make(map[bool]bool)
		for _, text := range binding.IPs {
			ip, err := netip.ParseAddr(text)
			if err != nil || ip.String() != text || ip.Zone() != "" || ip.Is4In6() || families[ip.Is4()] {
				return nil, registryError("addresses must be canonical, unzoned and unique within each family")
			}
			if _, exists := protected.byIP[ip]; exists {
				return nil, registryError("protected addresses must be unique across nodes")
			}
			families[ip.Is4()] = true
			protected.byIP[ip] = binding.NodeID
		}
		protected.byID[binding.NodeID] = binding
	}
	return protected, nil
}

// encoding/json accepts duplicate object keys. Reject those before decoding the
// typed schema, including inside each node entry. Values are never logged.
func uniqueJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			seen := make(map[string]bool)
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return ErrProtectedNodesConfig
				}
				seen[name] = true
				if err := uniqueJSONValue(decoder); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := uniqueJSONValue(decoder); err != nil {
					return err
				}
			}
		default:
			return ErrProtectedNodesConfig
		}
		_, err = decoder.Token()
	}
	return err
}

func (p *protectedNodes) validateNode(candidate types.NodeView) error {
	if p == nil {
		return nil
	}
	if !candidate.Valid() {
		return fmt.Errorf("%w: invalid node candidate", ErrProtectedNode)
	}
	for _, ip := range candidate.IPs() {
		if id, protected := p.byIP[ip]; protected && candidate.ID() != id {
			return fmt.Errorf("%w: address belongs to protected node %d", ErrProtectedNode, id)
		}
	}
	if binding, protected := p.byID[candidate.ID()]; protected {
		fingerprint := sha256.Sum256([]byte(candidate.MachineKey().String()))
		if candidate.TypedUserID() != binding.OwnerID || candidate.IsTagged() || candidate.IsEphemeral() ||
			hex.EncodeToString(fingerprint[:]) != binding.MachineKeySHA256 || len(candidate.IPs()) != len(binding.IPs) {
			return fmt.Errorf("%w: node %d identity, owner or personal status changed", ErrProtectedNode, candidate.ID())
		}
		seen := make(map[netip.Addr]bool, len(binding.IPs))
		for _, ip := range candidate.IPs() {
			if seen[ip] || p.byIP[ip] != candidate.ID() {
				return fmt.Errorf("%w: node %d address set changed", ErrProtectedNode, candidate.ID())
			}
			seen[ip] = true
		}
	}
	return p.validateRoutes(candidate.ID(), candidate.ApprovedRoutes().AsSlice())
}

func (p *protectedNodes) denyDelete(id types.NodeID) error {
	if p != nil {
		if _, protected := p.byID[id]; protected {
			return fmt.Errorf("%w: deletion of node %d is blocked", ErrProtectedNode, id)
		}
	}
	return nil
}

func (p *protectedNodes) denyTags(id types.NodeID) error {
	if p != nil {
		if _, protected := p.byID[id]; protected {
			return fmt.Errorf("%w: tagging node %d would remove personal ownership", ErrProtectedNode, id)
		}
	}
	return nil
}

func (p *protectedNodes) validateBrowserReauth(existing types.NodeView, owner types.UserID, requestTags []string) error {
	if err := p.validateNode(existing); err != nil {
		return err
	}
	if p != nil {
		if binding, protected := p.byID[existing.ID()]; protected && (owner != binding.OwnerID || len(requestTags) != 0) {
			return fmt.Errorf("%w: browser reauthentication must retain node %d owner and personal status", ErrProtectedNode, existing.ID())
		}
	}
	return nil
}

func (p *protectedNodes) validatePreauth(existing types.NodeView, pak *types.PreAuthKey) error {
	if err := p.validateNode(existing); err != nil {
		return err
	}
	if p != nil {
		if binding, protected := p.byID[existing.ID()]; protected &&
			(pak == nil || pak.IsTagged() || pak.Ephemeral || pak.User == nil || types.UserID(pak.User.ID) != binding.OwnerID) {
			return fmt.Errorf("%w: preauth reauthentication must retain node %d personal, non-ephemeral ownership", ErrProtectedNode, existing.ID())
		}
	}
	return nil
}

func (p *protectedNodes) validateRoutes(id types.NodeID, routes []netip.Prefix) error {
	if p == nil {
		return nil
	}
	for _, route := range routes {
		if !route.IsValid() || route != route.Masked() {
			return fmt.Errorf("%w: route is invalid or non-canonical", ErrProtectedNode)
		}
		if route.Bits() == 0 {
			continue // Existing IPv4/IPv6 exit routes do not claim a specific device.
		}
		for address, owner := range p.byIP {
			if id != owner && route.Contains(address) {
				return fmt.Errorf("%w: route would claim protected node %d address", ErrProtectedNode, owner)
			}
		}
	}
	return nil
}

func (p *protectedNodes) denyBackfill() error {
	if p != nil && len(p.byID) != 0 {
		return fmt.Errorf("%w: address backfill is blocked while protected bindings exist", ErrProtectedNode)
	}
	return nil
}
