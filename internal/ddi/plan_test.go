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
	s.Network.DDNS = true
	if _, err := try(); err == nil || plan.Revalidate(s, r, existing, now) == nil {
		t.Fatal("dynamic DNS authority allowed a static change")
	}
	s.Network.DDNS = false
	s.Network.Relays = []string{"192.0.2.1"}
	if _, err := try(); err == nil {
		t.Fatal("managed grant ignored relay policy")
	}
	s.Network.Relays = nil
	s.Network.Classes = []ClientClass{{Name: "LabPrint"}}
	if _, err := try(); err == nil {
		t.Fatal("managed grant ignored class policy")
	}
	s.Network.Classes = nil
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

func TestHeldAddressSurvivesUnrelatedRelease(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "other"}},
		Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{{Address: "192.0.2.50", Device: "other"}}},
		Records: []Record{{Type: "SOA", Name: scope.Zone, Zone: scope.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: scope.Reverse, Zone: scope.Reverse, Values: []string{"serial"}}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	area := Range{"192.0.2.50", "192.0.2.59"}
	req := Request{"printer-08.lab.test", "02:00:00:00:00:08", "facilities", "print", "2030-01-01"}
	p, err := Propose(s, area, []Assignment{{Address: "192.0.2.51", Device: "waiting"}}, req, "dev", "request-2", now)
	if err != nil || p.Claim.Address != "192.0.2.52" {
		t.Fatal(p, err)
	}
	s.Network.Leases = []Lease{}
	if n, err := Progress(p, s, area, nil, now); n != 0 || err != nil {
		t.Errorf("lower addresses cleared: progress %d: %v", n, err)
	}
	if _, err = Progress(p, s, Range{area.First, "192.0.2.51"}, nil, now); err == nil {
		t.Error("accepted a claim outside the grant")
	}
	if _, err = Progress(p, s, area, []Assignment{{Address: p.Claim.Address, Device: "other"}}, now); err == nil {
		t.Error("accepted a competing claim")
	}
	s.Network.Leases = []Lease{{Address: p.Claim.Address, Device: "other"}}
	if _, err = Progress(p, s, area, nil, now); err == nil {
		t.Error("accepted a lease on the held address")
	}
}

func TestBINDSnapshotIsCompleteButNotManaged(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	s := Snapshot{DNS: BIND9, Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "other"}}, Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{}}}
	for _, src := range []string{"BIND 9 " + scope.Zone, "BIND 9 " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	if !s.Complete(now) || s.Managed() {
		t.Fatal("fresh BIND observations should be complete for reading and never managed")
	}
	if _, err := Propose(s, Range{"192.0.2.50", "192.0.2.59"}, nil, req, "dev", "request-1", now); err != ErrReadOnlyZones {
		t.Fatal("request accepted on read-only zones", err)
	}
	mixed := s
	mixed.DNS = ""
	if mixed.Complete(now) {
		t.Fatal("BIND sources accepted as PowerDNS observations")
	}
	s.Records = []Record{{Name: "opaque.lab.test.", Type: "TYPE65280", Values: []string{`\# 1 00`}}}
	for _, f := range s.Findings(now) {
		if f.Source == PowerDNS {
			t.Fatal("finding mislabelled as PowerDNS on a BIND site")
		}
	}
}

func TestManagedBINDPlanIgnoresOnlyItsOwnSerial(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	soa := func(serial string) string { return "ns.lab.test. host.lab.test. " + serial + " 3600 600 86400 30" }
	s := Snapshot{DNS: BIND9, ZoneUpdates: true, Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "other"}}, Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{}},
		Records: []Record{{Type: "SOA", Name: scope.Zone, Zone: scope.Zone, Values: []string{soa("7")}}, {Type: "SOA", Name: scope.Reverse, Zone: scope.Reverse, Values: []string{soa("7")}}}}
	for _, src := range []string{"BIND 9 " + scope.Zone, "BIND 9 " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	r := Range{"192.0.2.50", "192.0.2.59"}
	plan, err := Propose(s, r, nil, req, "dev", "request-1", now)
	if err != nil || plan.Steps[2].Provider != BIND9 || plan.Steps[3].Provider != BIND9 {
		t.Fatal("managed BIND request refused or mislabelled", plan.Steps, err)
	}
	s.Records[0].Values = []string{soa("8")}
	if err := plan.Revalidate(s, r, nil, now); err != nil {
		t.Fatal("a serial change alone invalidated the plan")
	}
	if s.Records[0].Values[0] != soa("8") {
		t.Fatal("the observation was altered")
	}
	s.Records[0].Values = []string{"ns.lab.test. host.lab.test. 8 3600 600 86400 31"}
	if plan.Revalidate(s, r, nil, now) == nil {
		t.Fatal("ignored a zone policy change")
	}
	s.Records[0].Values = []string{soa("8")}
	s.Records = append(s.Records, Record{Type: "DNSKEY", Name: scope.Zone, Zone: scope.Zone, Values: []string{"key"}})
	if _, err := Propose(s, r, nil, req, "dev", "request-2", now); err == nil {
		t.Fatal("accepted a signed zone")
	}
}
