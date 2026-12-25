// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNextStep(t *testing.T) {
	p := Plan{ID: "change-01", RetireOn: "2026-03-31", Claim: Assignment{Name: "a.lab.test."}}
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d }
	for _, x := range []struct {
		state, now, role string
		due, listed      bool
	}{
		{"verified", "2026-02-28", "", false, false},
		{"verified", "2026-03-01", "requester", true, true},
		{"verified", "2026-03-31", "requester", true, true},
		{"retired", "2026-05-01", "", false, false},
		{"proposed", "2026-01-01", "approver", false, true},
		{"approved", "2026-01-01", "operator", false, true},
		{"awaiting-observation", "2026-01-01", "observer", false, true},
		{"from-a-newer-version", "2026-01-01", "operator", false, true},
	} {
		a, listed := p.Next(x.state, day(x.now))
		if listed != x.listed || a.Role != x.role || (a.Due != "") != x.due || listed && a.Action == "" {
			t.Fatal(x, a, listed)
		}
	}
	early, _ := p.Next("verified", day("2026-03-30"))
	late, _ := p.Next("verified", day("2026-03-31"))
	if early.Action == late.Action {
		t.Fatal("an overdue device looks the same as an expiring one")
	}
	p.RetireOn = "soon"
	if _, listed := p.Next("verified", day("2026-01-01")); !listed {
		t.Fatal("skipped an unreadable date")
	}
	list := []Attention{{ID: "c", State: "proposed"}, {ID: "b", Due: "2026-04-01"}, {ID: "a", Due: "2026-03-01"}, {ID: "d", State: "approved"}}
	SortAttention(list)
	if got := list[0].ID + list[1].ID + list[2].ID + list[3].ID; got != "abdc" {
		t.Fatal(got)
	}
}

// The shipped alert must cover every state in which a change can stop partway.
func TestAlertCoversStoppedChanges(t *testing.T) {
	raw, err := os.ReadFile("../../examples/prometheus-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`zonectl_changes\{state=~"([^"]+)"`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("no rule for changes")
	}
	match := regexp.MustCompile("^(?:" + string(m[1]) + ")$")
	for state, next := range nextSteps {
		if stopped := strings.Contains(next[1], "stopped partway"); stopped != match.MatchString(state) {
			t.Error(state, "stopped partway:", stopped)
		}
	}
}
