// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	maxFreeze       = 90 * 24 * time.Hour
	maxLead         = 90 * 24 * time.Hour
	maxWindow       = 7 * 24 * time.Hour
	ScheduleRetries = 5
	maxNeeds        = 10
)

// Freeze stops new changes at one site. A change that already wrote to a
// provider may finish.
type Freeze struct {
	ID, Reason, By        string
	From, Until           time.Time
	LiftedBy, LiftedCause string `json:",omitempty"`
}

// Schedule runs one approved revision inside its window or not at all.
type Schedule struct {
	ID, Revision, By string
	Start, Until     time.Time
	After            []Need `json:",omitempty"`
	State            string // waiting, running, finished, stopped, missed or cancelled
	Attempts         int
	Tried            *time.Time `json:",omitempty"`
	Last             string     `json:",omitempty"`
}

// Need is a change that must reach a state before a schedule may start. A new
// revision of that change is another change, so it never satisfies the need.
type Need struct{ ID, Revision, State string }

// NewNeed waits for a device to be verified, or for a retired one to be released.
func NewNeed(p Plan, revision string) Need {
	if p.Retirement != nil {
		return Need{p.ID, revision, "retired"}
	}
	return Need{p.ID, revision, "verified"}
}

// Unmet says what the need still waits for. A broken need can never be met.
func (n Need) Unmet(revision, state string) (waits string, broken bool) {
	switch {
	case state == "cancelled" || state == Superseded:
		return n.ID + " was " + state, true
	case revision != n.Revision:
		return n.ID + " was changed after this schedule was made", true
	case state == n.State:
		return "", false
	}
	return n.ID + " is " + state + " and must be " + n.State, false
}

// Open reports a schedule that can still run.
func (s Schedule) Open() bool { return s.State == "waiting" || s.State == "running" }

// CheckNeeds refuses repeated changes and schedules that wait for each other.
func CheckNeeds(id string, after []string, open []Schedule) error {
	if len(after) > maxNeeds {
		return errors.New("a schedule can wait for at most 10 other changes")
	}
	seen := map[string]bool{}
	for _, a := range after {
		if seen[a] {
			return errors.New("name each change only once")
		}
		seen[a] = true
	}
	next := slices.Clone(after)
	visited := map[string]bool{}
	for len(next) > 0 {
		at := next[0]
		next = next[1:]
		if at == id {
			return errors.New("these changes would wait for each other")
		}
		if visited[at] {
			continue
		}
		visited[at] = true
		for _, s := range open {
			if s.ID == at && s.Open() {
				for _, n := range s.After {
					next = append(next, n.ID)
				}
			}
		}
	}
	return nil
}

// WindowEvent is one stored event about freezes and schedules.
type WindowEvent struct {
	Kind, Actor string
	Occurred    time.Time
	Body        json.RawMessage
}

func parseWindow(from, until string, now time.Time, lead, length time.Duration) (time.Time, time.Time, error) {
	a, e1 := time.Parse(time.RFC3339, from)
	b, e2 := time.Parse(time.RFC3339, until)
	a, b = a.UTC(), b.UTC()
	if e1 != nil || e2 != nil {
		return a, b, errors.New("use times such as 2026-01-31T22:00:00Z with a time zone")
	}
	if !b.After(a) || !b.After(now) || a.Before(now.Add(-5*time.Minute)) || a.After(now.Add(lead)) || b.Sub(a) > length {
		return a, b, errors.New("the window must start now or later and end after it starts, within the allowed length")
	}
	return a, b, nil
}

func NewFreeze(id, from, until, reason, by string, now time.Time) (Freeze, error) {
	a, b, err := parseWindow(from, until, now, maxLead, maxFreeze)
	if err == nil && strings.TrimSpace(reason) == "" {
		err = errors.New("give a reason for the freeze")
	}
	return Freeze{ID: id, From: a, Until: b, Reason: strings.TrimSpace(reason), By: by}, err
}
func NewSchedule(id, revision, start, until, by string, now time.Time) (Schedule, error) {
	a, b, err := parseWindow(start, until, now, maxLead, maxWindow)
	return Schedule{ID: id, Revision: revision, Start: a, Until: b, By: by, State: "waiting"}, err
}

// Active returns the freeze that is in force, preferring the one that ends last.
func Active(list []Freeze, now time.Time) *Freeze {
	var out *Freeze
	for i, f := range list {
		if f.LiftedBy == "" && !now.Before(f.From) && now.Before(f.Until) && (out == nil || f.Until.After(out.Until)) {
			out = &list[i]
		}
	}
	return out
}

// Due reports whether a schedule may start or continue now. The wait doubles
// after each attempt, from 10 seconds.
func (s Schedule) Due(now time.Time) bool {
	if s.Tried != nil && now.Before(s.Tried.Add(5*time.Second<<min(s.Attempts, 10))) {
		return false
	}
	return s.Open() && !now.Before(s.Start) && now.Before(s.Until)
}

// Expired reports a schedule whose window closed before it finished.
func (s Schedule) Expired(now time.Time) bool {
	return s.Open() && !now.Before(s.Until)
}

// Windows rebuilds freezes and schedules from history in stored order. The
// latest schedule of a change replaces earlier ones.
func Windows(events []WindowEvent) ([]Freeze, []Schedule, error) {
	freezes, schedules := map[string]*Freeze{}, map[string]*Schedule{}
	bad := errors.New("unreadable change window history")
	for _, e := range events {
		var b struct {
			Freeze
			Revision, Result string
			Start            time.Time
			After            []Need
		}
		if json.Unmarshal(e.Body, &b) != nil || b.ID == "" {
			return nil, nil, bad
		}
		f, s := freezes[b.ID], schedules[b.ID]
		same := s != nil && s.Revision == b.Revision
		switch e.Kind {
		case "freeze":
			if f != nil {
				return nil, nil, bad
			}
			freezes[b.ID] = &Freeze{ID: b.ID, From: b.From, Until: b.Until, Reason: b.Reason, By: e.Actor}
		case "unfreeze":
			if f == nil {
				return nil, nil, bad
			}
			f.LiftedBy, f.LiftedCause = e.Actor, b.Reason
		case "scheduled":
			schedules[b.ID] = &Schedule{ID: b.ID, Revision: b.Revision, Start: b.Start, Until: b.Until, After: b.After, By: e.Actor, State: "waiting"}
		case "schedule-run":
			if !same {
				return nil, nil, bad
			}
			s.State = "running"
			s.Attempts++
			at := e.Occurred
			s.Tried = &at
		case "schedule-result":
			if !same {
				return nil, nil, bad
			}
			s.Last = b.Reason
			if b.Result != "" {
				s.State = b.Result
			}
		case "unscheduled":
			if !same {
				return nil, nil, bad
			}
			s.State, s.Last = "cancelled", b.Reason
		default:
			return nil, nil, bad
		}
	}
	fs, ss := []Freeze{}, []Schedule{}
	for _, f := range freezes {
		fs = append(fs, *f)
	}
	for _, s := range schedules {
		ss = append(ss, *s)
	}
	slices.SortFunc(fs, func(a, b Freeze) int { return cmp.Or(a.From.Compare(b.From), cmp.Compare(a.ID, b.ID)) })
	slices.SortFunc(ss, func(a, b Schedule) int { return cmp.Or(a.Start.Compare(b.Start), cmp.Compare(a.ID, b.ID)) })
	return fs, ss, nil
}
