// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

func TestRecoverOnlyOrderedEffects(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "02:00:00:00:00:45"}},
		Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100-192.0.2.149"}, Leases: []Lease{}},
		Records: []Record{{Name: scope.Zone, Zone: scope.Zone, Type: "SOA", Values: []string{"1"}}, {Name: scope.Reverse, Zone: scope.Reverse, Type: "SOA", Values: []string{"1"}}}}
	for _, system := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{system, "lab/internal", now, now.Add(time.Minute), ""})
	}
	area := Range{"192.0.2.50", "192.0.2.59"}
	p, err := Propose(s, area, nil, Request{"printer.lab.test", "02:00:00:00:00:07", "site", "device", "2030-01-01"}, "dev", "printer-1", now)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		n, err := Progress(p, s, area, nil, now)
		if want == -1 {
			if err == nil {
				t.Fatal("accepted foreign change")
			}
			return
		}
		if err != nil || n != want {
			t.Fatalf("progress %d, want %d: %v", n, want, err)
		}
	}
	check(0)
	f := Record{Name: p.Claim.Name, Zone: scope.Zone, Type: "A", Values: []string{p.Claim.Address}, TTL: 20}
	r := Record{Name: "50." + scope.Reverse, Zone: scope.Reverse, Type: "PTR", Values: []string{p.Claim.Name}, TTL: 20}
	s.Records = append(s.Records, f)
	check(-1)
	s.Records = s.Records[:2]
	s.Network.Reservations = []Assignment{p.Claim}
	s.Network.ReservationDigests = []string{"provider value"}
	check(1)
	s.Records = append(s.Records, r)
	check(-1)
	s.Records[2] = f
	check(2)
	s.Records = append(s.Records, r)
	check(3)
	s.Network.Leases = []Lease{{Address: p.Claim.Address, Device: "other"}}
	check(-1)
	s.Network.Leases = []Lease{}
	s.Records[3].Values = []string{"other.lab.test."}
	check(-1)
	s.Records[3] = r
	s.Records[2].Values = append(s.Records[2].Values, "192.0.2.89")
	check(-1)
}

// PowerDNS can list the values of a set in another order after any change in the
// zone, also after our own.
func TestOrderOfValuesIsNoChange(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	servers := func(list ...string) Record {
		return Record{Name: scope.Zone, Zone: scope.Zone, Type: "NS", TTL: 300, Values: list}
	}
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "02:00:00:00:00:45"}},
		Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100-192.0.2.149"}, Leases: []Lease{}},
		Records: []Record{{Name: scope.Zone, Zone: scope.Zone, Type: "SOA", Values: []string{"1"}}, {Name: scope.Reverse, Zone: scope.Reverse, Type: "SOA", Values: []string{"1"}}, servers("ns2.lab.test.", "ns1.lab.test.")}}
	for _, system := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{system, "lab/internal", now, now.Add(time.Minute), ""})
	}
	area, ask := Range{"192.0.2.50", "192.0.2.59"}, Request{"printer.lab.test", "02:00:00:00:00:07", "site", "device", "2030-01-01"}
	p, err := Propose(s, area, nil, ask, "dev", "printer-1", now)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Request{{ask.Name, ask.Device, strings.Repeat("x", 201), "device", ask.RetireOn}, {ask.Name, ask.Device, "site", strings.Repeat("x", 501), ask.RetireOn}, {ask.Name, ask.Device, "site\n=1+1", "device", ask.RetireOn}} {
		if _, err := Propose(s, area, nil, bad, "dev", "printer-2", now); err == nil || !strings.Contains(err.Error(), "in one line of up to 200 bytes") {
			t.Fatal(len(bad.Owner), len(bad.Reason), err)
		}
	}
	// An earlier version took the order of the server.
	old, err := buildPlan(s, area, nil, ask, "dev", "printer-1", now, "", planRules, 0)
	if err != nil || Fingerprint(old) == Fingerprint(p) {
		t.Fatal("the order of the server makes no difference", err)
	}
	if err := old.Revalidate(s, area, nil, now); err != nil {
		t.Fatal("an approval of an earlier version is lost: ", err)
	}
	s.Records[2] = servers("ns1.lab.test.", "ns2.lab.test.")
	if err := p.Revalidate(s, area, nil, now); err != nil {
		t.Fatal(err)
	}
	s.Records[2] = servers("ns1.lab.test.", "ns3.lab.test.")
	if p.Revalidate(s, area, nil, now) == nil {
		t.Fatal("another name server is no change")
	}
}
