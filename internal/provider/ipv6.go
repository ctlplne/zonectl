// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"zonectl/internal/ddi"
)

type Profile6 struct {
	Scope  ddi.V6Scope
	Socket string
}

type config6 struct {
	Dhcp6 struct {
		Subnets []struct {
			ID     int
			Subnet string
			Pools  []struct{ Pool string }
			PD     []struct {
				Prefix    string
				Length    int `json:"prefix-len"`
				Delegated int `json:"delegated-len"`
			} `json:"pd-pools"`
		} `json:"subnet6"`
		Shared []any `json:"shared-networks"`
	}
}
type leases6 struct {
	Leases []struct {
		IP        string `json:"ip-address"`
		Length    int    `json:"prefix-len"`
		ID        int    `json:"subnet-id"`
		Type      string
		IAID      uint32
		CLTT      int64
		Preferred int64 `json:"preferred-lft"`
		Valid     int64 `json:"valid-lft"`
		State     int
	}
}

func (c Config) Collect6(ctx context.Context, profile Profile6) ddi.IPv6 {
	s := profile.Scope
	out := ddi.IPv6{Scope: s, Source: c.source("Kea DHCPv6")}
	fail := func(msg string) ddi.IPv6 { out.Source.Problem = msg; out.Leases = nil; return out }
	if s.Validate() != nil || !keaSocket(profile.Socket) {
		return fail("IPv6 collection not configured")
	}
	c.Socket, c.Scope.Prefix = profile.Socket, s.Subnet // which selects the DHCPv6 service
	var cfg config6
	if err := c.kea(ctx, "config-get", nil, &cfg); err != nil {
		return fail(err.Error())
	}
	if len(cfg.Dhcp6.Subnets) != 1 || len(cfg.Dhcp6.Shared) > 0 {
		return fail("dedicated IPv6 scope required")
	}
	sub := cfg.Dhcp6.Subnets[0]
	if sub.ID != s.SubnetID || sub.Subnet != s.Subnet || len(sub.PD) != 1 {
		return fail("IPv6 subnet scope mismatch")
	}
	pd := sub.PD[0]
	p, e := netip.ParseAddr(pd.Prefix)
	if e != nil || netip.PrefixFrom(p, pd.Length).String() != s.Delegation || pd.Delegated != s.DelegatedBits {
		return fail("prefix delegation mismatch")
	}
	for _, pool := range sub.Pools {
		if !s.ContainsPool(pool.Pool) {
			return fail("address pool outside scope")
		}
		out.Pools = append(out.Pools, pool.Pool)
	}
	var list leases6
	if err := c.kea(ctx, "lease6-get-all", map[string]any{"subnets": []int{s.SubnetID}}, &list); err != nil {
		return fail(err.Error())
	}
	if list.Leases == nil {
		return fail("incomplete IPv6 response")
	}
	leases, err := list.validate(s)
	if err != nil {
		return fail(err.Error())
	}
	out.Leases = leases
	use, err := out.Usage(time.Now())
	if err != nil {
		return fail(err.Error())
	}
	out.Delegations = &use
	return out
}
func (list leases6) validate(s ddi.V6Scope) ([]ddi.V6Lease, error) {
	out := []ddi.V6Lease{}
	for _, lease := range list.Leases {
		value, err := s.Resource(lease.IP, lease.Type, lease.Length)
		if err != nil || lease.ID != s.SubnetID || lease.CLTT <= 0 || lease.Preferred < 0 || lease.Valid < 0 || lease.Preferred > lease.Valid || lease.Valid > 4294967295 {
			return nil, errors.New("invalid or out-of-scope IPv6 lease")
		}
		out = append(out, ddi.V6Lease{Resource: value, Type: lease.Type, IAID: lease.IAID, Start: lease.CLTT, PreferredUntil: lease.CLTT + lease.Preferred, End: lease.CLTT + lease.Valid, State: lease.State})
	}
	return out, nil
}
