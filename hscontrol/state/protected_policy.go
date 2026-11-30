package state

import (
	"fmt"
	"net/netip"

	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/types"
)

func (p *protectedNodes) validatePolicy(cfg *types.Config, raw []byte) error {
	if p == nil {
		return nil
	}
	var pools []netip.Prefix
	for _, prefix := range []*netip.Prefix{cfg.PrefixV4, cfg.PrefixV6} {
		if prefix != nil {
			pools = append(pools, *prefix)
		}
	}
	addresses := make([]netip.Addr, 0, len(p.byIP))
	for address := range p.byIP {
		addresses = append(addresses, address)
	}
	if err := policyv2.ValidateProtectedSources(raw, pools, addresses); err != nil {
		return fmt.Errorf("%w: policy source protection: %v", ErrProtectedNodesConfig, err)
	}
	return nil
}
