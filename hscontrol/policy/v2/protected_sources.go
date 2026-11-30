package v2

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/types/views"
)

// ValidateProtectedSources requires static overlay sources in network rules to
// name exact protected addresses. Identity-based sources follow node ownership
// and remain unrestricted by this additional policy check.
func ValidateProtectedSources(raw []byte, pools []netip.Prefix, protected []netip.Addr) error {
	if len(pools) == 0 {
		return fmt.Errorf("protected policy sources require configured overlay pools")
	}
	for _, pool := range pools {
		if !pool.IsValid() {
			return fmt.Errorf("protected policy sources require valid overlay pools")
		}
	}

	pol, err := unmarshalPolicy(raw)
	if err != nil {
		return err
	}
	if pol == nil || (pol.ACLs == nil && pol.Grants == nil) {
		return fmt.Errorf("protected policy sources forbid an implicit allow-all policy")
	}

	for _, acl := range pol.ACLs {
		for _, source := range acl.Sources {
			if err := validateProtectedSource(pol, source, pools, protected); err != nil {
				return err
			}
		}
	}
	for _, grant := range pol.Grants {
		if len(grant.InternetProtocols) == 0 {
			continue
		}
		for _, source := range grant.Sources {
			if err := validateProtectedSource(pol, source, pools, protected); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateProtectedSource(pol *Policy, source Alias, pools []netip.Prefix, protected []netip.Addr) error {
	switch source := source.(type) {
	case *Username, *Group, *Tag:
		return nil
	case *AutoGroup:
		if source.Is(AutoGroupMember) || source.Is(AutoGroupTagged) {
			return nil
		}
		if !source.Is(AutoGroupDangerAll) {
			return fmt.Errorf("protected policy source %q is unsupported", source.String())
		}
	case *Prefix, *Host, Asterix:
	default:
		return fmt.Errorf("protected policy source type %T is unsupported", source)
	}

	resolved, err := source.Resolve(pol, nil, views.Slice[types.NodeView]{})
	if err != nil {
		return fmt.Errorf("resolving protected policy source %q: %w", source.String(), err)
	}
	for _, prefix := range resolved.Prefixes() {
		for _, pool := range pools {
			if prefix.Overlaps(pool) &&
				(prefix.Bits() != prefix.Addr().BitLen() || !slices.Contains(protected, prefix.Addr())) {
				return fmt.Errorf("static mesh source %q must resolve to exact protected addresses", source.String())
			}
		}
	}

	return nil
}
