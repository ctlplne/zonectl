// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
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
