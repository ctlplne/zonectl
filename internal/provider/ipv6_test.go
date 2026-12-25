// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"strings"
	"testing"
	"zonectl/internal/ddi"
)

func TestLeaseScopeAndMinimization(t *testing.T) {
	s := ddi.V6Scope{SubnetID: 17, Subnet: "2001:db8:7::/64", Delegation: "2001:db8:7100::/48", DelegatedBits: 64}
	fixture := `{"leases":[{"cltt":1000,"duid":"synthetic-identifier","iaid":12,"ip-address":"2001:db8:7100:ffff::","prefix-len":64,"type":"IA_PD","subnet-id":17,"preferred-lft":50,"valid-lft":60}]}`
	parse := func(raw string) ([]ddi.V6Lease, error) {
		var data leases6
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			t.Fatal(err)
		}
		return data.validate(s)
	}
	l, e := parse(fixture)
	if e != nil || len(l) != 1 || l[0].End != 1060 || l[0].Resource != "2001:db8:7100:ffff::/64" {
		t.Fatal(l, e)
	}
	// Kea keeps the lease of a device that signed off, and ends it at once.
	released := strings.NewReplacer(`"preferred-lft":50`, `"preferred-lft":0`, `"valid-lft":60`, `"valid-lft":0,"state":3`).Replace(fixture)
	if l, err := parse(released); err != nil || l[0].End != 1000 || l[0].State != 3 {
		t.Fatal(l, err)
	}
	b, _ := json.Marshal(l)
	if strings.Contains(string(b), "synthetic-identifier") {
		t.Fatal("raw DUID retained")
	}
	for _, bad := range [][2]string{{"7100", "7101"}, {"ffff::", "ffff::1"}, {"17", "18"}, {"64", "63"}, {"IA_PD", "IA_NA"}, {"50", "70"}} {
		if _, err := parse(strings.Replace(fixture, bad[0], bad[1], 1)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
func TestSparseScope(t *testing.T) {
	s := ddi.V6Scope{SubnetID: 1, Subnet: "2001:db8:7::/64", Delegation: "2001:db8:7100::/48", DelegatedBits: 64}
	for _, p := range []string{"2001:db8:7::/80", "2001:db8:7::100 - 2001:db8:7::ffff"} {
		if !s.ContainsPool(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{"2001:db8:7::/63", "2001:db8:7::1/80", "192.0.2.0/24", "2001:db8:7::100 - 2001:db8:8::1", "2001:db8:7::2-2001:db8:7::1"} {
		if s.ContainsPool(p) {
			t.Fatal(p)
		}
	}
	s.Delegation = s.Subnet
	if s.Validate() == nil {
		t.Fatal("overlapping pools")
	}
}
