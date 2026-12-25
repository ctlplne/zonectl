// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestSiteAlertLife(t *testing.T) {
	a := SiteAlert{ID: "device/x", Kind: "device", Level: "warning", Problem: "one", State: "open"}
	s := SiteAlert{ID: "source/dhcp-leases", Kind: "source", Level: "urgent", Problem: "HTTP 500", State: "open"}
	all := []string{"source", "due", "device", "plan"}
	if got := SiteAlertChanges(nil, []SiteAlert{a, s}, all); len(got) != 2 {
		t.Fatal(got)
	}
	if got := SiteAlertChanges([]SiteAlert{a, s}, []SiteAlert{a, s}, all); len(got) != 0 {
		t.Fatal("repeated", got)
	}
	other := s
	other.Problem = "HTTP 502"
	if got := SiteAlertChanges([]SiteAlert{s}, []SiteAlert{other}, all); len(got) != 0 {
		t.Fatal("another error text of the same outage is not news", got)
	}
	changed := a
	changed.Problem = "two"
	if got := SiteAlertChanges([]SiteAlert{a}, []SiteAlert{changed}, all); len(got) != 1 {
		t.Fatal("a second alteration was hidden")
	}
	if got := SiteAlertChanges([]SiteAlert{a, s}, nil, []string{"source", "due"}); len(got) != 1 || got[0].ID != s.ID || got[0].State != "fixed" {
		t.Fatal("a device was judged without its sources", got)
	}
	var events []WindowEvent
	at := time.Unix(1000, 0)
	for i, state := range []string{"open", "open", "fixed", "open"} {
		x := a
		x.State = state
		body, _ := json.Marshal(x)
		events = append(events, WindowEvent{Kind: "alert", Occurred: at.Add(time.Duration(i) * time.Hour), Body: body})
	}
	list, err := SiteAlerts(events[:2])
	if err != nil || len(list) != 1 || !list[0].Since.Equal(at) {
		t.Fatal(list, err)
	}
	if list, _ = SiteAlerts(events[:3]); list[0].Fixed == nil {
		t.Fatal(list)
	}
	if list, _ = SiteAlerts(events); list[0].Fixed != nil || !list[0].Since.Equal(at.Add(3*time.Hour)) {
		t.Fatal("a new problem took over the old start", list)
	}
}

func TestProblemsAreCut(t *testing.T) {
	now := time.Now()
	var changes []Managed
	for range maxProblems + 5 {
		changes = append(changes, Managed{State: "verified", Plan: Plan{ID: "x", RetireOn: "2001-01-01"}})
	}
	found, judged := Snapshot{}.Problems(nil, changes, now)
	if len(found) != maxProblems || slices.Contains(judged, "due") || slices.Contains(judged, "device") {
		t.Fatal(len(found), judged)
	}
}

// While a server is silent, nobody knows whether its pair agrees again.
func TestAnOutageRepairsNothing(t *testing.T) {
	now := time.Now()
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	open := []SiteAlert{{ID: "source/dhcp-peer", Kind: "source", Level: "urgent", State: "open"}, {ID: "source/forward-zone", Kind: "source", Level: "urgent", State: "open"}, {ID: "plan/x", Kind: "plan", Level: "notice", State: "open"}}
	fixed := func(s Snapshot, plan []Assignment) (out []string) {
		found, judged := s.Problems(plan, nil, now)
		for _, a := range SiteAlertChanges(open, found, judged) {
			if a.State == "fixed" {
				out = append(out, a.ID)
			}
		}
		return
	}
	plan := []Assignment{{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: "02:00:00:00:00:45"}}
	if got := fixed(s, plan); !slices.Equal(got, []string{"plan/x", "source/dhcp-peer", "source/forward-zone"}) && !slices.Equal(got, []string{"source/dhcp-peer", "source/forward-zone"}) {
		t.Fatal(got)
	}
	if got := fixed(s, nil); slices.Contains(got, "plan/x") {
		t.Fatal("judged without a saved plan", got)
	}
	s.Sources[2].Problem = "HTTP 500"
	if got := fixed(s, plan); !slices.Equal(got, []string{"source/forward-zone"}) {
		t.Fatal("an outage of another server closed the alert about the pair", got)
	}
}
