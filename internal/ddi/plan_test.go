// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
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
	for i := range s.Sources {
		src := &s.Sources[i]
		src.Observed = time.Time{}
		if src.Fresh(now) || s.Complete(now) {
			t.Errorf("missing observation time on %s counted as current", src.System)
		}
		if _, err := try(); err == nil || plan.Revalidate(s, r, existing, now) == nil {
			t.Errorf("accepted a change without an observation time on %s", src.System)
		}
		src.Observed = now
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
	if relayed, err := try(); err != nil || relayed.Claim != plan.Claim {
		t.Fatal("a relayed subnet refused a reservation", err)
	}
	s.Network.Relays = nil
	s.Network.Classes = []ClientClass{{Name: "LabPrint"}}
	if beside, err := try(); err != nil || !strings.HasSuffix(beside.Steps[1].After, "options from class LabPrint") {
		t.Fatal("a class that only adds options stopped the change, or was not shown", beside.Steps, err)
	}
	if plan.Revalidate(s, r, existing, now) == nil {
		t.Fatal("a class appeared after approval")
	}
	s.Network.Restricts = []string{"Kea drops the clients of class DROP"}
	if _, err := try(); err == nil || !strings.Contains(err.Error(), "class DROP") {
		t.Fatal("ignored a setting that can stop the device", err)
	}
	s.Network.Classes, s.Network.Restricts = nil, nil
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

func TestReverseZoneCoversPrefix(t *testing.T) {
	for _, x := range []struct {
		prefix, reverse string
		ok              bool
	}{
		{"192.0.2.0/24", "2.0.192.in-addr.arpa.", true},
		{"192.0.2.64/26", "2.0.192.in-addr.arpa.", true},
		{"198.18.32.0/22", "18.198.in-addr.arpa.", true},
		{"10.20.0.0/16", "10.in-addr.arpa.", true},
		{"192.0.2.4/30", "2.0.192.in-addr.arpa.", true},
		{"198.18.32.0/22", "32.18.198.in-addr.arpa.", false}, // covers one of four
		{"192.0.2.0/24", "3.0.192.in-addr.arpa.", false},
		{"192.0.2.0/24", "02.0.192.in-addr.arpa.", false},
		{"192.0.2.0/24", "in-addr.arpa.", false},
		{"10.0.0.0/15", "10.in-addr.arpa.", false},
		{"192.0.2.0/31", "2.0.192.in-addr.arpa.", false},
		{"192.0.2.1/24", "2.0.192.in-addr.arpa.", false},
	} {
		s := scope
		s.Prefix, s.Reverse = x.prefix, x.reverse
		if (s.Validate() == nil) != x.ok {
			t.Fatal(x)
		}
	}
}

func TestOnlyPrerequisitesInvalidateAnApproval(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	site := scope
	site.Prefix, site.Reverse = "198.18.32.0/22", "18.198.in-addr.arpa."
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	build := func() Snapshot {
		s := Snapshot{Scope: site, Plan: []Assignment{{Address: "198.18.32.9", Device: "other"}}, Network: DHCP{Prefix: site.Prefix, SettingsDigest: "policy", Pools: []string{"198.18.34.0 - 198.18.35.200"}, Leases: []Lease{}},
			Records: []Record{
				{Type: "SOA", Name: site.Zone, Zone: site.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: site.Reverse, Zone: site.Reverse, Values: []string{"serial"}},
				{Type: "NS", Name: "branch.lab.test.", Zone: site.Zone, Values: []string{"ns.branch.lab.test."}},
				{Type: "A", Name: "*.apps.lab.test.", Zone: site.Zone, Values: []string{"203.0.113.9"}},
				{Type: "NS", Name: "33.18.198.in-addr.arpa.", Zone: site.Reverse, Values: []string{"ns.lab.test."}}}}
		for _, src := range []string{"PowerDNS " + site.Zone, "PowerDNS " + site.Reverse, "Kea subnet", "Kea leases"} {
			s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
		}
		return s
	}
	r := Range{"198.18.32.255", "198.18.33.255"}
	plan, err := Propose(build(), r, nil, req, "dev", "request-1", now)
	if err != nil || plan.Claim.Address != "198.18.32.255" || plan.Rules != planRules {
		t.Fatal("a /22 can use an address that ends in 255", plan.Claim, err)
	}
	for name, edit := range map[string]func(*Snapshot){
		"another device in the plan": func(s *Snapshot) { s.Plan = append(s.Plan, Assignment{Address: "198.18.32.10", Device: "second"}) },
		"another reservation":        func(s *Snapshot) { s.Network.Reservations = []Assignment{{Address: "198.18.32.11", Device: "third"}} },
		"another record": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "A", Name: "www.lab.test.", Zone: site.Zone, Values: []string{"203.0.113.1"}})
		},
		"another lease": func(s *Snapshot) { s.Network.Leases = []Lease{{Address: "198.18.34.4", Device: "fourth"}} },
	} {
		s := build()
		edit(&s)
		if err := plan.Revalidate(s, r, nil, now); err != nil {
			t.Fatal("unrelated edit stopped the change:", name)
		}
		old, err := buildPlan(build(), r, nil, req, "dev", "request-1", now, "", 0, 0)
		if err != nil || old.Rules != 0 || old.Revalidate(build(), r, nil, now) != nil {
			t.Fatal("an older plan no longer validates", err)
		}
		if name != "another lease" && old.Revalidate(s, r, nil, now) == nil {
			t.Fatal("an older plan silently changed its rules:", name)
		}
	}
	for name, edit := range map[string]func(*Snapshot){
		"address in the plan": func(s *Snapshot) { s.Plan = append(s.Plan, Assignment{Address: "198.18.32.255", Device: "second"}) },
		"address reserved":    func(s *Snapshot) { s.Network.Reservations = []Assignment{{Address: "198.18.32.255", Device: "third"}} },
		"address leased":      func(s *Snapshot) { s.Network.Leases = []Lease{{Address: "198.18.32.255", Device: "fourth"}} },
		"device declined":     func(s *Snapshot) { s.Network.Leases = []Lease{{Address: "198.18.34.9", Device: req.Device, State: 1}} },
		"DHCP policy":         func(s *Snapshot) { s.Network.SettingsDigest = "changed" },
		"pool":                func(s *Snapshot) { s.Network.Pools = []string{"198.18.34.0 - 198.18.35.201"} },
		"zone policy":         func(s *Snapshot) { s.Records[0].Values = []string{"other"} },
		"address in DNS": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "A", Name: "x.lab.test.", Zone: site.Zone, Values: []string{"198.18.32.255"}})
		},
		"name in DNS": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "TXT", Name: "printer-07.lab.test.", Zone: site.Zone})
		},
		"name in a PTR": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "PTR", Name: "9.32.18.198.in-addr.arpa.", Zone: site.Reverse, Values: []string{"printer-07.lab.test."}})
		},
		"wildcard over name": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "A", Name: "*.lab.test.", Zone: site.Zone})
		},
		"DNAME over reverse": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "DNAME", Name: "32.18.198.in-addr.arpa.", Zone: site.Reverse})
		},
		"delegation of reverse": func(s *Snapshot) {
			s.Records = append(s.Records, Record{Type: "NS", Name: "32.18.198.in-addr.arpa.", Zone: site.Reverse})
		},
	} {
		s := build()
		edit(&s)
		if plan.Revalidate(s, r, nil, now) == nil {
			t.Fatal("ignored a conflict:", name)
		}
	}
	// An approved lifetime outlives a later change of the site's setting.
	slow := build()
	slow.RecordTTL = 3600
	if long, err := Propose(slow, r, nil, req, "dev", "request-1", now); err != nil || long.TTL() != 3600 || !strings.HasSuffix(long.Steps[2].After, " TTL 3600") || long.Revalidate(build(), r, nil, now) != nil {
		t.Fatal("wrong record lifetime", long.Steps, err)
	}
	if plan.TTL() != PublishTTL {
		t.Fatal(plan.TTL())
	}
	// PowerDNS raises the serial with each write, including our own.
	soa := func(s Snapshot, serial, refresh string) Snapshot {
		s.Records[0].Values = []string{"ns.lab.test. host.lab.test. " + serial + " " + refresh + " 600 86400 30"}
		return s
	}
	for rules, survives := range []bool{false, false, true} {
		p, err := buildPlan(soa(build(), "7", "3600"), r, nil, req, "dev", "request-1", now, "", rules, 0)
		if err != nil || p.Revalidate(soa(build(), "7", "3600"), r, nil, now) != nil {
			t.Fatal(rules, err)
		}
		if (p.Revalidate(soa(build(), "8", "3600"), r, nil, now) == nil) != survives {
			t.Fatal("wrong treatment of a new serial in format", rules)
		}
		if p.Revalidate(soa(build(), "7", "60"), r, nil, now) == nil {
			t.Fatal("ignored another SOA field in format", rules)
		}
	}
	for _, name := range []string{"x.branch.lab.test", "x.apps.lab.test", "branch.lab.test"} {
		q := req
		q.Name = name
		if _, err := Propose(build(), r, nil, q, "dev", "request-2", now); err == nil {
			t.Fatal("published under a delegation or wildcard", name)
		}
	}
	// 198.18.33.0/24 is delegated in the reverse zone, so nothing there is offered.
	if _, err := Propose(build(), Range{"198.18.33.1", "198.18.33.9"}, nil, req, "dev", "request-3", now); err == nil {
		t.Fatal("allocated an address whose reverse name is delegated")
	}
	plan.Rules = planRules + 1
	if plan.Revalidate(build(), r, nil, now) == nil {
		t.Fatal("accepted unknown plan rules")
	}
}
