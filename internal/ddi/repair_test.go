// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// carryOut makes the proposed changes in a model of the services.
func carryOut(t *testing.T, s Snapshot, r Repair) Snapshot {
	t.Helper()
	s.Plan, s.Records = slices.Clone(s.Plan), slices.Clone(s.Records)
	s.Network.Reservations = slices.Clone(s.Network.Reservations)
	for _, x := range r.Steps {
		switch {
		case x.Provider == "Address plan":
			for i := range s.Plan {
				if s.Plan[i].Name == x.Target {
					s.Plan[i].Address = x.After
				}
			}
		case x.Provider == "Kea":
			for i := range s.Network.Reservations {
				if s.Network.Reservations[i].Device == x.Target {
					s.Network.Reservations[i].Address = strings.Fields(x.After)[0]
				}
			}
		default:
			name, typ, _ := strings.Cut(x.Target, " ")
			s.Records = slices.DeleteFunc(s.Records, func(r Record) bool { return r.Name == name && r.Type == typ })
			if x.After != "absent" {
				s.Records = append(s.Records, Record{Name: name, Type: typ, TTL: 20, Values: []string{strings.Fields(x.After)[0]}})
			}
		}
	}
	s.Network.Leases = []Lease{} // The device asks again and gets its reservation.
	return s
}

func TestRepairs(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	const mac = "02:00:00:00:00:45"
	fresh := func() Snapshot {
		s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: mac, Owner: "Facilities"}},
			Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Reservations: []Assignment{{Address: "192.0.2.46", Device: mac, Name: "plotter"}},
				Leases: []Lease{{Address: "192.0.2.46", Device: mac, End: now.Unix() + 30}}},
			Records: []Record{{Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.46"}}, {Name: "45.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 20, Values: []string{"unexpected.lab.test."}}}}
		for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
			s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
		}
		return s
	}
	s := fresh()
	list := s.Repairs(now)
	if len(list) != 2 || list[0].Keep != "plan" || list[1].Keep != "device" || list[0].Blocked+list[1].Blocked != "" {
		t.Fatalf("%+v", list)
	}
	if len(list[0].Steps) != 3 || list[0].Steps[2].Before != "unexpected.lab.test." {
		t.Fatalf("%+v", list[0].Steps)
	}
	if said := s.Disagreements(now); len(said) != 1 || !strings.Contains(said[0], "plotter.lab.test. at 192.0.2.45. ") || !strings.Contains(said[0], "has 192.0.2.46 for plotter.lab.test. A and the plan needs 192.0.2.45 TTL 20.") {
		t.Fatal(said)
	}
	// The foreign name at the old address is not ours to remove.
	if len(list[1].Steps) != 2 || list[1].Steps[1] != (Step{"PowerDNS", "46.2.0.192.in-addr.arpa. PTR", "absent", "plotter.lab.test. TTL 20", "Remove it again."}) {
		t.Fatalf("%+v", list[1].Steps)
	}
	for _, r := range list {
		done := carryOut(t, s, r)
		if left := done.Repairs(now); len(left) != 0 {
			t.Fatalf("keeping the %s left %+v", r.Keep, left)
		}
		for _, f := range done.Findings(now) {
			if strings.Contains(f.Problem, "differs") || strings.Contains(f.Problem, "conflict") {
				t.Fatal(r.Keep, f)
			}
		}
	}
	// A name left at the address the device had is taken back.
	s.Records = append(s.Records, Record{Name: "46.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 20, Values: []string{"plotter.lab.test."}})
	if x := s.Repairs(now)[0]; len(x.Steps) != 4 || x.Steps[3].After != "absent" || len(carryOut(t, s, x).Repairs(now)) != 0 {
		t.Fatalf("%+v", x)
	}
	for name, change := range map[string]func(*Snapshot){
		"reserved for": func(s *Snapshot) {
			s.Network.Reservations = append(s.Network.Reservations, Assignment{Address: "192.0.2.45", Device: "other"})
		},
		"has a lease of": func(s *Snapshot) {
			s.Network.Leases = append(s.Network.Leases, Lease{Address: "192.0.2.45", Device: "other", End: now.Unix() + 9})
		},
		"declined":          func(s *Snapshot) { s.Network.Leases = append(s.Network.Leases, Lease{Address: "192.0.2.45", State: 1}) },
		"only its provider": func(s *Snapshot) { s.Records[0].HasComments = true },
		"several values":    func(s *Snapshot) { s.Records[0].Values = []string{"192.0.2.46", "192.0.2.99"} },
	} {
		s := fresh()
		change(&s)
		if got := s.Repairs(now); len(got) == 0 || !strings.Contains(got[0].Blocked, name) {
			t.Fatalf("%s: %+v", name, got)
		}
	}
	s = fresh()
	s.Plan = append(s.Plan, Assignment{Address: "192.0.2.46", Name: "other.lab.test.", Device: "other"})
	if got := s.Repairs(now); got[1].Keep != "device" || !strings.Contains(got[1].Blocked, "is planned for other.lab.test.") {
		t.Fatalf("%+v", got[1])
	}
	s = fresh()
	if got := s.Repairs(now.Add(2 * time.Minute)); len(got) != 0 {
		t.Fatal("proposed from expired observations", got)
	}
	s.Sources[3].Problem = "offline"
	if got := s.Repairs(now); len(got) != 0 {
		t.Fatal("proposed without leases", got)
	}
}

// Keeping the address that a device uses must not take a name or an address
// from somebody else.
func TestRepairsRespectOthers(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	const mac = "02:00:00:00:00:45"
	leased := func(records ...Record) Snapshot {
		s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: mac, Owner: "Facilities"}},
			Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Leases: []Lease{{Address: "192.0.2.120", Device: mac, End: now.Unix() + 30}}}, Records: records}
		for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
			s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
		}
		return s
	}
	// Without a reservation, the pool would give the address to the next device.
	list := leased().Repairs(now)
	if len(list) != 2 || list[1].Blocked != "" || len(list[1].Steps) != 4 || list[1].Steps[1] != (Step{"Kea", mac, "absent", "192.0.2.120 plotter.lab.test", "Remove it again."}) {
		t.Fatalf("%+v", list)
	}
	for why, r := range map[string]Record{
		"the reverse name of 192.0.2.120 belongs to someone.lab.test.": {Name: "120.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 20, Values: []string{"someone.lab.test."}},
		"someone.lab.test. also has the address 192.0.2.120":           {Name: "someone.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.120"}},
	} {
		list := leased(r).Repairs(now)
		if len(list) != 2 || list[0].Blocked != "" || list[1].Blocked != why {
			t.Errorf("%s: %+v", why, list)
		}
	}
	s := leased(Record{Name: "plotter.lab.test.", Type: "CNAME", TTL: 20, Values: []string{"new.lab.test."}})
	list = s.Repairs(now)
	if len(list) != 2 || !strings.Contains(list[0].Blocked, "is an alias (CNAME) of new.lab.test.") || !strings.Contains(list[1].Blocked, "is an alias") {
		t.Errorf("%+v", list)
	}
	if !slices.ContainsFunc(s.Findings(now), func(f Finding) bool { return f.Problem == "plotter.lab.test. is an alias (CNAME) of new.lab.test." }) {
		t.Error("no finding names the alias", s.Findings(now))
	}
}

// A /16 can have 65,000 devices. Comparing them must not take minutes.
func TestLargePlanIsComparedQuickly(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	for i := range 65000 {
		a := Assignment{Address: fmt.Sprintf("198.18.%d.%d", i>>8, i&255), Name: fmt.Sprintf("h%d.lab.test.", i), Device: fmt.Sprintf("02:00:00:00:%02x:%02x", i>>8, i&255), Owner: "x"}
		s.Plan = append(s.Plan, a)
		s.Network.Reservations = append(s.Network.Reservations, a)
		s.Network.Leases = append(s.Network.Leases, Lease{Address: a.Address, Device: a.Device, End: now.Unix() + 60})
		s.Records = append(s.Records, Record{Name: a.Name, Zone: scope.Zone, Type: "A", TTL: 20, Values: []string{a.Address}, ManagedType: true},
			Record{Name: fmt.Sprintf("%d.%d.18.198.in-addr.arpa.", i&255, i>>8), Zone: scope.Reverse, Type: "PTR", TTL: 20, Values: []string{a.Name}, ManagedType: true})
	}
	s.Records[7].Values = []string{"other.lab.test."}
	start := used(t)
	findings, repairs := s.Findings(now), s.Repairs(now)
	took := used(t) - start
	t.Log("65000 devices:", took)
	if len(findings) != 1 || len(repairs) != 1 || took > patience*5*time.Second {
		t.Fatal(len(findings), len(repairs), took)
	}
}

func TestReservedReverseCoverage(t *testing.T) {
	s := Snapshot{Scope: scope}
	plan := Assignment{Device: "02:00:00:00:00:01", Address: "192.0.2.1", Name: "host.lab.test."}
	other := plan
	other.Address = "192.0.2.2"
	check := func(want string) {
		t.Helper()
		got := s.reservedPTR(s.index(), plan, other)
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("reserved %s, got %q, want %q", other.Address, got, want)
		}
	}
	check("No PTR")
	s.Records = []Record{{Zone: scope.Reverse, Name: "2.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{plan.Name}}}
	check("")
	s.Records[0].Values = nil
	s.Records[0].Disabled = []string{plan.Name}
	check("No PTR")
	s.Records[0].Policy = "provider"
	check("provider policy")
	s.Records[0].Type = "CNAME"
	check("alias")
	s.Records = nil
	other.Address = "192.0.3.2"
	check("")
	other.Address = NoAddress
	check("")
	other = plan
	check("")
}
