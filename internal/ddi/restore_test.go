// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReconcile(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	const mac = "02:00:00:00:00:07"
	p := Plan{ID: "printer-07-001", Scope: scope, Claim: Assignment{Address: "192.0.2.50", Name: "printer-07.lab.test.", Device: mac}}
	gone := p
	gone.Retirement = &Retirement{}
	live := func(parts string) Snapshot {
		s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
		for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
			s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
		}
		if strings.Contains(parts, "R") {
			s.Network.Reservations = append(s.Network.Reservations, Assignment{Address: "192.0.2.50", Device: mac})
		}
		if strings.Contains(parts, "X") {
			s.Network.Reservations = append(s.Network.Reservations, Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:08"})
		}
		if strings.Contains(parts, "A") {
			s.Records = append(s.Records, Record{Name: "printer-07.lab.test.", Type: "A", Values: []string{"192.0.2.50"}})
		}
		if strings.Contains(parts, "P") {
			s.Records = append(s.Records, Record{Name: "50.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{"printer-07.lab.test."}})
		}
		return s
	}
	for _, x := range []struct {
		p                 Plan
		state, live, want string
	}{
		{p, "proposed", "RAP", "proposed"}, {p, "retired", "", "retired"},
		{p, "approved", "", "approved"}, {p, "approved", "R", "persisting"}, {p, "approved", "RA", "publishing-PTR"}, {p, "approved", "RAP", "awaiting-observation"},
		{p, "publishing-A", "R", "publishing-A"}, {p, "publishing-A", "RAP", "awaiting-observation"},
		{p, "verified", "RAP", "verified"}, {p, "verified", "", Superseded}, {p, "verified", "X", Superseded}, {p, "verified", "RA", "problem"}, {p, "verified", "XA", "problem"},
		{p, "awaiting-observation", "AP", "problem"},
		{gone, "retire-proposed", "RAP", "retire-proposed"}, {gone, "retire-proposed", "", Superseded},
		{gone, "retire-approved", "RAP", "retire-approved"}, {gone, "retire-approved", "RP", "withdrawing-PTR"}, {gone, "retire-approved", "R", "unreserving"},
		{gone, "retire-approved", "", "persisting-retirement"}, {gone, "withdrawing-A", "RAP", "problem"}, {gone, "removed", "", "removed"},
		{gone, "on-hold", "", "on-hold"}, {gone, "on-hold", "X", Superseded}, {gone, "on-hold", "RAP", "problem"},
	} {
		got := x.p.Reconcile(x.state, live(x.live), now)
		if (x.want == "problem") != (got.Problem != "") || x.want != "problem" && got.Next != x.want {
			t.Errorf("%s with %q: want %s, got %+v", x.state, x.live, x.want, got)
		}
		if slices.Index(WorkStates, got.Next) < slices.Index(WorkStates, x.state) {
			t.Errorf("%s went back to %s", x.state, got.Next)
		}
	}
	blind := live("")
	blind.Sources[3].Problem = "offline"
	if p.Reconcile("verified", blind, now).Problem == "" {
		t.Fatal("judged without leases")
	}
	t.Run("current lease conflicts with restored ownership", func(t *testing.T) {
		const other = "02:00:00:00:00:08"
		for _, test := range []struct {
			parts, device string
			state         int
			blocked       bool
		}{
			{"RAP", other, 0, true}, {"RAP", mac, 1, true},
			{"RAP", mac, 0, false}, {"", mac, 0, true},
			{"X", mac, 0, true}, {"X", other, 0, false},
		} {
			s := live(test.parts)
			s.Network.Leases = []Lease{{Address: p.Claim.Address, Device: test.device, State: test.state, Start: now.Unix() - 5, End: now.Unix() + 55}}
			got := p.Reconcile("verified", s, now)
			if (got.Problem != "") != test.blocked || test.blocked && got.Next != "verified" {
				t.Errorf("services %q lease %+v: %+v", test.parts, s.Network.Leases, got)
			}
		}
	})
	t.Run("the other server knows a recent lease", func(t *testing.T) {
		s := live("RAP")
		s.Network.HA = &KeaStatus{Member: "first", Partner: "second", Mode: "hot-standby", Role: "primary", State: "hot-standby", LastState: "hot-standby", InTouch: true}
		peer := s.Network
		peer.HA = &KeaStatus{Member: "second", Partner: "first", Mode: "hot-standby", Role: "standby", State: "hot-standby", LastState: "hot-standby", InTouch: true}
		peer.Leases = []Lease{{Address: p.Claim.Address, Device: "02:00:00:00:00:08", Start: now.Unix() - 1, End: now.Unix() + 59}}
		s.Peer = &KeaPeer{Source: Source{"Kea peer", "lab/internal", now, now.Add(time.Minute), ""}, Network: peer}
		if !s.Complete(now) || !strings.Contains(p.Reconcile("verified", s, now).Problem, peer.Leases[0].Device) {
			t.Fatal("missed a conflict inside the replication grace interval", s.PeerProblem(now))
		}
	})
	t.Run("an expired lease waits for reclamation", func(t *testing.T) {
		s := live("")
		s.Network.Leases = []Lease{{Address: p.Claim.Address, Device: mac, Start: now.Unix() - 60, End: now.Unix()}}
		if got := p.Reconcile("verified", s, now); got.Problem == "" || got.Next != "verified" {
			t.Fatal(got)
		}
		s.Network.Leases[0].State = 2
		if got := p.Reconcile("verified", s, now); got.Problem != "" || got.Next != Superseded {
			t.Fatal(got)
		}
		s.Network.Leases[0].State = 0
		s.Network.Leases[0].End = now.Unix() + 20
		if got := gone.Reconcile("on-hold", s, now); got.Problem != "" || got.Next != "on-hold" || !strings.Contains(got.Why, "lease") {
			t.Fatal(got)
		}
	})
}
