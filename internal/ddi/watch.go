// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// SiteAlert is one problem that a scheduled check of a site found. Its ID holds
// no name, address or device identifier, because other systems receive it.
type SiteAlert struct {
	ID, Kind, Name, Address string // Kind is source, device, due or plan
	Level, Problem, Action  string
	State                   string // open or fixed
	Since                   time.Time
	Fixed                   *time.Time `json:",omitempty"`
}

// Managed is one change of zonectl with its state.
type Managed struct {
	Plan  Plan
	State string
}

const maxProblems = 200

// Problems lists everything that needs a person now, and the kinds of problem
// that this check could judge. Without an answer from every source, nothing is
// known about devices. The snapshot may hold lookups for a part of the plan
// only, so answers are not compared here.
//
// judged holds kinds, or the IDs of single alerts.
func (s Snapshot) Problems(plan []Assignment, changes []Managed, now time.Time) (out []SiteAlert, judged []string) {
	sources := []string{"source"}
	defer func() {
		// Sources come first. If the list was cut off, a missing device proves nothing.
		if len(out) >= maxProblems {
			judged = sources
		}
	}()
	add := func(a SiteAlert) {
		if a.State = "open"; len(out) < maxProblems {
			out = append(out, a)
		}
	}
	source := func(id, name, problem string) {
		add(SiteAlert{ID: "source/" + id, Kind: "source", Name: name, Level: "urgent", Problem: problem, Action: "Check this server and the way to it. Changes wait until it answers."})
	}
	ids := []string{"forward-zone", "reverse-zone", "dhcp-subnet", "dhcp-leases"}
	for i, src := range s.Sources {
		if !src.Fresh(now) && i < len(ids) {
			source(ids[i], src.System, src.System+" did not answer. "+cmp.Or(src.Problem, "The answer came too late")+".")
		}
	}
	if len(s.Sources) == len(ids) && len(out) == 0 {
		if p := s.PeerProblem(now); p != "" {
			source("dhcp-peer", "Kea peer", p)
		}
		if p := s.ReplicaProblem(now); p != "" {
			source("secondary", "Secondary name server", p+".")
		}
	} else {
		// A pair cannot be compared while one side is silent, so nothing is known
		// about it, and an open alert about the pair stays open.
		sources = nil
		for _, id := range ids {
			sources = append(sources, "source/"+id)
		}
	}
	complete := s.Complete(now)
	judged = append(slices.Clone(sources), "due")
	for _, c := range changes {
		a, id := c.Plan.Claim, c.Plan.ID
		if next, ok := c.Plan.Next(c.State, now); ok && c.State == "verified" {
			level := "notice"
			if due, err := time.Parse(time.DateOnly, c.Plan.RetireOn); err != nil || !now.Before(due) {
				level = "warning"
			}
			add(SiteAlert{ID: "due/" + id, Kind: "due", Name: a.Name, Address: a.Address, Level: level, Problem: "Its retirement date is " + c.Plan.RetireOn + ".", Action: next.Action})
		}
		if !complete || !slices.Contains([]string{"awaiting-observation", "verified", "retire-proposed", "retire-approved"}, c.State) {
			continue
		}
		bare := s
		bare.Answers = nil
		if d := c.Plan.differences(bare); len(d) > 0 {
			add(SiteAlert{ID: "device/" + id, Kind: "device", Name: a.Name, Address: a.Address, Level: "warning", Problem: "The published change was altered outside zonectl: " + strings.Join(d, ". ") + ".", Action: "Compare it with the live services, then restore it or retire the device."})
		}
	}
	if !complete {
		return out, judged
	}
	judged = append(judged, "device")
	// The secondary and the peer were judged above, with fewer lookups.
	full := s
	full.Plan, full.Replication, full.Peer, full.Network.HA = plan, nil, nil, nil
	seen := map[string]bool{}
	repairs := full.Repairs(now)
	if len(repairs) < maxRepairs && len(plan) > 0 {
		judged = append(judged, "plan")
	}
	for _, r := range repairs {
		if id := "plan/" + Fingerprint([]any{s.Scope, r.Device})[:16]; !seen[id] {
			seen[id] = true
			add(SiteAlert{ID: id, Kind: "plan", Name: r.Name, Address: r.Address, Level: "notice", Problem: "The address plan and the live services disagree about this device.", Action: "Save new observations and review the proposed repairs."})
		}
	}
	return out, judged
}

// SiteAlerts rebuilds the alerts of a site, open and urgent ones first.
func SiteAlerts(events []WindowEvent) ([]SiteAlert, error) {
	byID := map[string]SiteAlert{}
	for _, e := range events {
		var a SiteAlert
		if err := json.Unmarshal(e.Body, &a); err != nil || a.ID == "" || a.State != "open" && a.State != "fixed" {
			return nil, errors.New("unreadable site alert")
		}
		at := e.Occurred.UTC()
		old, known := byID[a.ID]
		a.Since, a.Fixed = at, nil
		if known && old.State == "open" {
			a.Since = old.Since
		}
		if a.State == "fixed" {
			a.Fixed = &at
		}
		byID[a.ID] = a
	}
	out := slices.Collect(maps.Values(byID))
	level := map[string]int{"urgent": 0, "warning": 1, "notice": 2}
	slices.SortFunc(out, func(a, b SiteAlert) int {
		return cmp.Or(cmp.Compare(a.State, b.State)*-1, cmp.Compare(level[a.Level], level[b.Level]), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// SiteAlertChanges returns the alerts to store. A problem is stored when it
// appears, when it changes, and when a check that could judge it no longer finds
// it.
func SiteAlertChanges(stored, found []SiteAlert, judged []string) []SiteAlert {
	open := map[string]SiteAlert{}
	for _, a := range stored {
		if a.State == "open" {
			open[a.ID] = a
		}
	}
	var out []SiteAlert
	for _, a := range found {
		if old, ok := open[a.ID]; !ok || old.Level != a.Level || a.Kind == "device" && old.Problem != a.Problem {
			out = append(out, a)
		}
		delete(open, a.ID)
	}
	for _, id := range slices.Sorted(maps.Keys(open)) {
		a := open[id]
		if !slices.Contains(judged, a.Kind) && !slices.Contains(judged, id) {
			continue
		}
		a.State, a.Fixed = "fixed", nil
		out = append(out, a)
	}
	return out
}
