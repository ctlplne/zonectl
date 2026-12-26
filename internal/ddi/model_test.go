// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

var scope = Scope{"tenant", "lab", "default", "internal", "192.0.2.0/24", "lab.test.", "2.0.192.in-addr.arpa.", 1}

const header = "address,name,device,owner\n"
const row = "192.0.2.42,Printer.LAB.test,02:00:00:00:00:42,Facilities\n"

func TestPlan(t *testing.T) {
	for _, v := range []string{"", row, header, header + row + "bad", header + "192.0.2.255,x.lab.test,02:00:00:00:00:01,o", header + strings.Replace(row, "LAB", "offLAB", 1), header + strings.Replace(row, "192.", "193.", 1), header + strings.Replace(row, "02:", "ff:", 1)} {
		if _, err := scope.CSV(strings.NewReader(v)); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	plan, err := scope.CSV(strings.NewReader(header + row + row))
	if err != nil || plan[0].Name != "printer.lab.test." {
		t.Fatal(plan, err)
	}
	snap := Snapshot{Scope: scope, Plan: plan}
	if len(snap.Findings(time.Now())) < 10 {
		t.Fatal("missing duplicate, unobserved DNS or lease warnings")
	}
}
func TestLeaseAndExpiry(t *testing.T) {
	now := time.Now()
	a, _ := scope.CSV(strings.NewReader(header + row))
	s := Snapshot{Scope: scope, Plan: a, Sources: []Source{
		{System: "PowerDNS " + scope.Zone, Location: "lab/internal", Observed: now, Expires: now.Add(time.Minute)},
		{System: "Kea subnet", Location: "lab/internal", Observed: now, Expires: now.Add(2 * time.Minute)},
		{System: "Kea leases", Location: "lab/internal", Observed: now, Expires: now.Add(2 * time.Minute)},
	}, Records: []Record{
		{Name: a[0].Name, Type: "A", Values: []string{a[0].Address}, ManagedType: true},
		{Name: "42.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{a[0].Name}, ManagedType: true}},
		Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{{Address: a[0].Address, Device: a[0].Device, End: now.Unix() + 100}}}}
	if f := s.Findings(now); len(f) != 0 {
		t.Fatal(f)
	}
	if f := s.Findings(now.Add(time.Minute)); len(f) != 1 {
		t.Fatal(f)
	}
	s.Network.Leases[0].State = 1
	if f := s.Findings(now); len(f) != 1 {
		t.Fatal(f)
	}
}

func TestTaggedPlan(t *testing.T) {
	const prefix = "address,name,device,owner,tags\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,Facilities,"
	plan, e := scope.CSV(strings.NewReader(prefix + "Printers lobby printers"))
	if e != nil || plan[0].Tags != "lobby printers" {
		t.Fatal(plan, e)
	}
	for _, bad := range []string{"#unsafe", "a,b", "bad/label", strings.Repeat("a", 64), strings.Repeat("tag ", 33)} {
		if _, err := scope.CSV(strings.NewReader(prefix + bad)); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestDeclineOutsidePlan(t *testing.T) {
	now := time.Unix(1000, 0)
	s := Snapshot{Scope: scope, Network: DHCP{Leases: []Lease{{Address: "192.0.2.46", State: 1, End: 2000}}}}
	for _, f := range s.Findings(now) {
		if f.Address == "192.0.2.46" && strings.Contains(f.Problem, "declined") && strings.Contains(f.Action, "on hold") {
			return
		}
	}
	t.Fatal("declined lease was hidden outside the plan")
}

func TestLeaseAbsenceRequiresCurrentEvidence(t *testing.T) {
	now := time.Unix(1000, 0)
	plan, err := scope.CSV(strings.NewReader(header + row))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		confirmed bool
	}{
		{"empty", true}, {"dns expired", true}, {"expired", false}, {"failed", false},
		{"missing", false}, {"wrong view", false}, {"different prefix", false}, {"no data", false},
		{"ambiguous", false}, {"future", false}, {"missing peer", false}, {"missing timestamp", false}, {"expired subnet", false}, {"expired source with saved lease", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Snapshot{Scope: scope, Plan: plan, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
			for _, system := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
				s.Sources = append(s.Sources, Source{System: system, Location: scope.Site + "/" + scope.View, Observed: now.Add(-time.Second), Expires: now.Add(time.Minute)})
			}
			switch tc.name {
			case "dns expired":
				s.Sources[0].Expires = now
			case "expired":
				s.Sources[3].Expires = now
			case "failed":
				s.Sources[3].Problem = "unreachable"
			case "missing":
				s.Sources = s.Sources[:3]
			case "wrong view":
				s.Sources[3].Location = scope.Site + "/outside"
			case "different prefix":
				s.Network.Prefix = "198.51.100.0/24"
			case "no data":
				s.Network.Leases = nil
			case "ambiguous":
				s.Sources = append(s.Sources, s.Sources[3])
			case "future":
				s.Sources[3].Observed = now.Add(time.Second)
			case "expired subnet":
				s.Sources[2].Expires = now
			case "missing timestamp":
				s.Sources[3].Observed = time.Time{}
			case "expired source with saved lease":
				s.Sources[3].Expires = now
				s.Network.Leases = []Lease{{Address: plan[0].Address, Device: plan[0].Device, End: now.Unix() + 60}}
			case "missing peer":
				s.Network.HA = &KeaStatus{}
			}
			var got []string
			for _, f := range s.Findings(now) {
				if f.Address == plan[0].Address && f.Source == "Kea" {
					got = append(got, f.Problem)
				}
			}
			want := "Lease status unknown"
			if tc.confirmed {
				want = "No current lease observed"
			}
			if len(got) != 1 || got[0] != want {
				t.Fatalf("want %q, got %v", want, got)
			}
		})
	}
}
