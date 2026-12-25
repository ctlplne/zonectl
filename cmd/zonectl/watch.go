// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// Watch compares a site with its services at a fixed interval and reports once
// a day. It reads only. Saved observations stay as a person saved them.
type Watch struct {
	EveryMinutes int
	ReportAt     string `json:",omitempty"` // HH:MM in UTC
}

const watchTick = 15 * time.Second

// watchRetry is shorter in tests.
var watchRetry = 10 * time.Second

func (w Watch) validate() error {
	if w.EveryMinutes < 5 || w.EveryMinutes > 1440 {
		return errors.New("Watch needs EveryMinutes from 5 to 1440")
	}
	if _, err := time.Parse("15:04", w.ReportAt); w.ReportAt != "" && err != nil {
		return errors.New("Watch.ReportAt is a time such as 06:30, in UTC")
	}
	return nil
}

// reportDue tells whether today's report time has passed without a report.
func (w Watch) reportDue(last, now time.Time) bool {
	at, err := time.Parse("15:04", w.ReportAt)
	if w.ReportAt == "" || err != nil {
		return false
	}
	now = now.UTC()
	due := time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), 0, 0, time.UTC)
	if now.Before(due) {
		due = due.AddDate(0, 0, -1)
	}
	return last.Before(due)
}

// watch runs beside people's work. Alerts live in the history, so a restart
// neither repeats one nor loses one.
func (s *Server) watch(ctx context.Context, slot chan struct{}, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	var checked time.Time
	for {
		select {
		case slot <- struct{}{}:
			if err := s.watchDue(ctx, &checked, time.Now()); err != nil {
				slog.Warn("site watch waiting", "site", s.Provider.Scope.Site, "problem", err.Error())
			}
			<-slot
		default: // The site is busy. Look again at the next tick.
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) watchDue(ctx context.Context, checked *time.Time, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if now.Sub(*checked) >= time.Duration(s.Watch.EveryMinutes)*time.Minute {
		if err := s.lookAround(ctx); err != nil {
			return errors.New("history or database unavailable")
		}
		*checked = now
		s.watched.Store(now.Unix())
	}
	due := false
	look := func(t *store.Tx) error {
		last, err := t.LastTime("report")
		due = err == nil && s.Watch.reportDue(last, now)
		return err
	}
	err := s.DB.Do(ctx, false, look)
	if err == nil && due {
		err = s.DB.Do(ctx, true, func(t *store.Tx) error {
			// Another process could have reported meanwhile.
			if err := look(t); err != nil || !due {
				return err
			}
			counts, err := s.count(t, now)
			if err != nil {
				return err
			}
			return t.Append("system", "report", rand.Text(), map[string]any{"State": "daily", "Counts": counts})
		})
	}
	if err != nil {
		return errors.New("history or database unavailable")
	}
	return nil
}

// lookAround reads the services once more before it reports a lost source, so a
// short interruption wakes nobody.
func (s *Server) lookAround(ctx context.Context) error {
	var plan []ddi.Assignment
	var changes []ddi.Managed
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var saved ddi.Snapshot
		if err := t.Latest("refresh", &saved); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		plan = saved.Plan
		jobs, err := t.Brief()
		for _, j := range jobs {
			changes = append(changes, ddi.Managed{Plan: j.Plan, State: j.State})
		}
		return err
	})
	if err != nil {
		return err
	}
	// One device is enough to compare a secondary. Reading zones, subnet and
	// leases covers the rest without a lookup for each device.
	sample := plan[:min(len(plan), 1)]
	snap := s.Provider.Collect(ctx, sample)
	if !snap.Complete(time.Now()) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(watchRetry):
		}
		// A change leaves a pair of DHCP servers incomplete for a heartbeat or two.
		// The next reading tells whether it is whole again.
		s.Provider.Settled(ctx)
		snap = s.Provider.Collect(ctx, sample)
	}
	found, judged := snap.Problems(plan, changes, time.Now())
	return s.DB.Do(ctx, true, func(t *store.Tx) error {
		stored, err := t.SiteAlerts()
		if err != nil {
			return err
		}
		for _, a := range ddi.SiteAlertChanges(stored, found, judged) {
			if err := t.Append("system", "alert", rand.Text(), a); err != nil {
				return err
			}
		}
		return nil
	})
}

// count holds the numbers of a daily report. It never holds a name.
func (s *Server) count(t *store.Tx, now time.Time) (map[string]int, error) {
	out := map[string]int{"managed": 0, "due": 0, "waiting-requester": 0, "waiting-approver": 0, "waiting-operator": 0, "waiting-observer": 0,
		"alerts-urgent": 0, "alerts-warning": 0, "alerts-notice": 0, "domain-problems": 0}
	jobs, err := t.Brief()
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		if j.State == "verified" {
			out["managed"]++
		}
		if a, ok := j.Plan.Next(j.State, now); ok {
			if j.State == "verified" {
				out["due"]++
			} else {
				out["waiting-"+a.Role]++
			}
		}
	}
	found, err := t.SiteAlerts()
	if err != nil {
		return nil, err
	}
	for _, a := range found {
		if a.State == "open" {
			out["alerts-"+a.Level]++
		}
	}
	domains, err := t.DomainAlerts()
	for _, a := range domains {
		if a.State == "open" {
			out["domain-problems"]++
		}
	}
	return out, err
}

func newWatched() *atomic.Int64 { return new(atomic.Int64) }
