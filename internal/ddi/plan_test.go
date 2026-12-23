package ddi

import (
	"testing"
	"time"
)

func TestPropose(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.50", Device: "other"}}, Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{{Address: "192.0.2.51", State: 1}}},
		Records: []Record{{Type: "SOA", Name: scope.Zone, Zone: scope.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: scope.Reverse, Zone: scope.Reverse, Values: []string{"serial"}}, {Name: "52." + scope.Reverse, Type: "TXT"}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	r := Range{"192.0.2.50", "192.0.2.59"}
	existing := []Assignment{{Address: "192.0.2.53", Device: "other"}}
	try := func() (Plan, error) { return Propose(s, r, existing, req, "dev", "request-1", now) }
	plan, err := try()
	if err != nil || plan.Claim.Address != "192.0.2.54" || len(plan.Steps) != 4 {
		t.Fatal(plan, err)
	}
	for _, bad := range []Range{{"192.0.2.10", "192.0.2.100"}, {"192.0.2.0", "192.0.2.1"}, {"192.0.2.150", "192.0.2.255"}, {"192.0.2.30", "192.0.2.29"}} {
		if _, _, e := bad.Addresses(scope, s.Network.Pools); e == nil {
			t.Fatal(bad)
		}
	}
	existing = append(existing, plan.Claim)
	if _, err := try(); err == nil {
		t.Fatal("duplicate identity")
	}
	existing = nil
	s.Sources[3].Problem = "lease service offline"
	if _, err := try(); err == nil {
		t.Fatal("accepted offline authority")
	}
	s.Sources[3].Problem = ""
	now = now.Add(time.Minute)
	if _, err := try(); err == nil {
		t.Fatal("accepted stale inventory")
	}
}
