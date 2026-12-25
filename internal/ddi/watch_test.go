// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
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
	if len(found) != maxProblems || len(judged) != 1 {
		t.Fatal(len(found), judged)
	}
}
