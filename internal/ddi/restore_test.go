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
}
