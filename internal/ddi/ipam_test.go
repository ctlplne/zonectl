// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

func TestExternalPlanHoldsAddressesNamesAndDevices(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "other"}}, Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{}},
		Records: []Record{{Type: "SOA", Name: scope.Zone, Zone: scope.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: scope.Reverse, Zone: scope.Reverse, Values: []string{"serial"}}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	live := Source{"NetBox", "lab/internal", now, now.Add(time.Minute), ""}
	try := func(holds ...Occupied) (Plan, error) {
		s.IPAM = &IPAM{Source: live, Occupied: holds}
		return Propose(s, Range{"192.0.2.50", "192.0.2.59"}, nil, req, "dev", "request-1", now)
	}
	plan, err := try(Occupied{First: "192.0.2.50", Last: "192.0.2.50"}, Occupied{First: "192.0.2.51", Last: "192.0.2.54"}, Occupied{First: "192.0.2.100", Last: "192.0.2.149"})
	if err != nil || plan.Claim.Address != "192.0.2.55" {
		t.Fatal("allocated held space", plan.Claim, err)
	}
	// A hold added on the claimed address after the proposal stops approval.
	s.IPAM = &IPAM{Source: live, Occupied: []Occupied{{First: "192.0.2.55", Last: "192.0.2.55"}}}
	if plan.Revalidate(s, Range{"192.0.2.50", "192.0.2.59"}, nil, now) == nil {
		t.Fatal("approved an address NetBox now holds")
	}
	for name, hold := range map[string]Occupied{
		"whole range":     {First: "192.0.2.50", Last: "192.0.2.59"},
		"same name":       {First: "192.0.2.9", Last: "192.0.2.9", Name: "Printer-07.lab.test."},
		"same device":     {First: "192.0.2.9", Last: "192.0.2.9", Device: "02:00:00:00:00:07"},
		"unreadable hold": {First: "192.0.2.9", Last: ""},
	} {
		if _, err := try(hold); err == nil {
			t.Fatal("ignored hold:", name)
		}
	}
	live.Expires = now
	if _, err := try(); err == nil {
		t.Fatal("allocated from an expired external plan")
	}
	live.Expires, live.Problem = now.Add(time.Minute), "NetBox unavailable"
	if _, err := try(); err == nil {
		t.Fatal("allocated without the external plan")
	}
}

func TestExternalPlanChanges(t *testing.T) {
	a := Assignment{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: "02:00:00:00:00:45", Owner: "Facilities"}
	b := Assignment{Address: "192.0.2.46", Name: "badge.lab.test.", Device: "02:00:00:00:00:46", Owner: "Security"}
	claim := Assignment{Address: "192.0.2.50", Name: "printer-07.lab.test.", Device: "02:00:00:00:00:07"}
	moved := a
	moved.Owner = "Print team"
	i := IPAM{Rows: []IPAMRow{{Assignment: moved}, {Assignment: Assignment{Address: "192.0.2.47", Name: "new.lab.test."}}}}
	got := i.Changes([]Assignment{a, b}, []Assignment{claim})
	want := []string{"192.0.2.45 changed", "192.0.2.47 added", "192.0.2.46 removed", "192.0.2.50 claim missing"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for n, c := range got {
		if c.Address+" "+c.Kind != want[n] {
			t.Fatal(got)
		}
	}
	i.Rows = append(i.Rows, IPAMRow{Assignment: Assignment{Address: "192.0.2.50", Name: "other.lab.test.", Device: "02:00:00:00:00:99"}})
	if got = i.Changes([]Assignment{a, b}, []Assignment{claim}); got[len(got)-1].Kind != "claim conflict" {
		t.Fatal(got)
	}
	claim.Owner = "Facilities"
	i.Rows[2].Assignment = claim
	if got = i.Changes([]Assignment{a, b}, []Assignment{claim}); got[len(got)-1].Kind == "claim conflict" {
		t.Fatal("matching claim reported as a conflict", got)
	}
}
