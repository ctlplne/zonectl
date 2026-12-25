// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

func TestSparseDelegationAndLookup(t *testing.T) {
	now := time.Unix(120, 0)
	v := IPv6{Scope: V6Scope{17, "2001:db8:7::/64", "2001:db8:7100::/48", 64},
		Source: Source{System: "Kea DHCPv6", Observed: now, Expires: now.Add(time.Minute)},
		Leases: []V6Lease{
			{Resource: "2001:db8:7::100", Type: "IA_NA", Start: 100, PreferredUntil: 150, End: 160},
			{Resource: "2001:db8:7100::/64", Type: "IA_PD", Start: 100, PreferredUntil: 150, End: 160},
			{Resource: "2001:db8:7100:ffff::/64", Type: "IA_PD", Start: 10, PreferredUntil: 100, End: 120},
		}}
	use, err := v.Usage(now)
	if err != nil || use.Total != "65536" || use.Active != 1 || use.Other != 1 {
		t.Fatal(use, err)
	}
	v.Delegations = &use
	for q, want := range map[string]int{"2001:db8:7100::42": 1, "2001:db8:7100::/48": 2, "2001:db8:7100:1::/64": 0, "2001:db8:7::/64": 1, "2001:db8:7::101": 0, "::/0": 3} {
		p, e := V6Query(q)
		result := v.Filter(p)
		if e != nil || len(result.Leases) != want || result.Delegations.Active != 1 || result.Leases == nil {
			t.Fatal(q, result, e)
		}
	}
	for _, q := range []string{"2001:db8:7::1/64", "192.0.2.0/24", "fe80::1%foo", "::ffff:192.0.2.1", "bad"} {
		if _, e := V6Query(q); e == nil {
			t.Fatal(q)
		}
	}
	if _, e := v.Usage(v.Source.Expires); e == nil {
		t.Fatal("accepted expired source")
	}
	v.Leases = append(v.Leases, v.Leases[1])
	if _, e := v.Usage(now); e == nil {
		t.Fatal("duplicate prefix")
	}
	v.Leases = nil
	if _, e := v.Usage(now); e == nil {
		t.Fatal("missing observation")
	}
	v.Leases = []V6Lease{}
	v.Scope.DelegatedBits = 128
	if u, e := v.Usage(now); e != nil || u.Total != "1208925819614629174706176" {
		t.Fatal(u, e)
	}
}
