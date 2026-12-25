// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type windowReport struct {
	Now       time.Time
	Active    *ddi.Freeze
	Freezes   []ddi.Freeze
	Schedules []ddi.Schedule
}

func frozen(f *ddi.Freeze) string {
	return "Changes are frozen until " + f.Until.Format(time.RFC3339) + ". " + f.Reason
}

// blocked returns the reason a new change may not start. Unreadable history
// blocks as well.
func blocked(t *store.Tx, now time.Time) (string, error) {
	freezes, _, err := t.Windows()
	if err != nil {
		return "", err
	}
	if f := ddi.Active(freezes, now); f != nil {
		return frozen(f), nil
	}
	return "", nil
}

// needs reports what a schedule still waits for, and whether that can happen.
func needs(t *store.Tx, x ddi.Schedule) (waits string, broken bool, err error) {
	for _, n := range x.After {
		job, err := t.Work(n.ID)
		if err != nil {
			return "", false, err
		}
		if waits, broken = n.Unmet(job.Revision, job.State); waits != "" {
			return waits, broken, nil
		}
	}
	return "", false, nil
}

// startable returns the reason a change may not make its first write now. That
// is a freeze, or a schedule of this change that waits for other changes.
func startable(t *store.Tx, id string, now time.Time) (string, error) {
	freezes, schedules, err := t.Windows()
	if err != nil {
		return "", err
	}
	if f := ddi.Active(freezes, now); f != nil {
		return frozen(f), nil
	}
	for _, x := range schedules {
		if x.ID != id || !x.Open() || x.Attempts > 0 {
			continue
		}
		if waits, _, err := needs(t, x); err != nil || waits != "" {
			return "This change is scheduled after others: " + waits + ". Cancel its schedule to go ahead without them.", err
		}
	}
	return "", nil
}

func (s *Server) windows(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	now := time.Now().UTC()
	if r.Method == http.MethodGet {
		var out windowReport
		err := s.DB.Do(ctx, false, func(t *store.Tx) error {
			freezes, schedules, e := t.Windows()
			out = windowReport{now, ddi.Active(freezes, now), freezes, schedules}
			return e
		})
		if err != nil {
			send(w, 503, "Unable to read change windows. No change will start until this works.")
			return
		}
		send(w, 200, out)
		return
	}
	var id, revision, from, until, reason string
	var after []string
	var want fields
	var allowed []string
	switch r.URL.Path {
	case "/v1/freeze":
		want, allowed = fields{"ID": &id, "From": &from, "Until": &until, "Reason": &reason}, []string{"operator", "approver"}
	case "/v1/unfreeze":
		// A separate person from the operator who applies changes.
		want, allowed = fields{"ID": &id, "Reason": &reason}, []string{"approver"}
	case "/v1/schedule":
		want, allowed = fields{"ID": &id, "Revision": &revision, "Start": &from, "Until": &until, "After": &after}, []string{"operator"}
	case "/v1/unschedule":
		want, allowed = fields{"ID": &id, "Revision": &revision, "Reason": &reason}, []string{"operator", "approver"}
	}
	if !slices.Contains(allowed, u.Role) {
		send(w, 403, "Your role cannot change this window.")
		return
	}
	_, needsRevision := want["Revision"]
	_, needsReason := want["Reason"]
	if !readInput(r.Body, want) || !validID.MatchString(id) || (needsRevision && !validRevision.MatchString(revision)) || (needsReason && (reason == "" || len(reason) > 500)) {
		send(w, 400, "Supply exactly the documented fields, with a reason of 1 to 500 bytes where one is needed.")
		return
	}
	var problem string
	var result any
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		freezes, schedules, err := t.Windows()
		if err != nil {
			return err
		}
		fi := slices.IndexFunc(freezes, func(f ddi.Freeze) bool { return f.ID == id })
		si := slices.IndexFunc(schedules, func(x ddi.Schedule) bool { return x.ID == id && x.Revision == revision })
		open := si >= 0 && schedules[si].Open()
		switch r.URL.Path {
		case "/v1/freeze":
			f, e := ddi.NewFreeze(id, from, until, reason, u.ID, now)
			if e != nil {
				problem = e.Error()
				return nil
			}
			if fi >= 0 {
				if freezes[fi] != f {
					problem = "This freeze ID is already used."
				}
				result = freezes[fi]
				return nil
			}
			result = f
			return t.Append(u.ID, "freeze", "freeze/"+id, f)
		case "/v1/unfreeze":
			if fi < 0 || freezes[fi].LiftedBy != "" || !now.Before(freezes[fi].Until) {
				problem = "No such freeze is planned or in force."
				return nil
			}
			f := freezes[fi]
			f.LiftedBy, f.LiftedCause = u.ID, reason
			result = f
			return t.Append(u.ID, "unfreeze", "unfreeze/"+id, map[string]string{"ID": id, "Reason": reason})
		case "/v1/schedule":
			job, e := t.Work(id)
			if errors.Is(e, pgx.ErrNoRows) {
				problem = "No matching change."
				return nil
			}
			if e != nil {
				return e
			}
			x, e := ddi.NewSchedule(id, revision, from, until, u.ID, now)
			if e != nil {
				problem = e.Error()
				return nil
			}
			if e = ddi.CheckNeeds(id, after, schedules); e != nil {
				problem = e.Error()
				return nil
			}
			for _, a := range after {
				first, e := t.Work(a)
				if errors.Is(e, pgx.ErrNoRows) {
					problem = "No change " + a + " to wait for."
					return nil
				}
				if e != nil {
					return e
				}
				n := ddi.NewNeed(first.Plan, first.Revision)
				if waits, broken := n.Unmet(first.Revision, first.State); broken {
					problem = waits + "."
					return nil
				}
				x.After = append(x.After, n)
			}
			if open {
				if schedules[si].Start != x.Start || schedules[si].Until != x.Until || !slices.Equal(schedules[si].After, x.After) {
					problem = "This change already has a schedule. Cancel it first."
				}
				result = schedules[si]
				return nil
			}
			if job.Revision != revision || (job.State != "approved" && job.State != "retire-approved") {
				problem = "Only the exact approved revision can be scheduled."
				return nil
			}
			result = x
			return t.Append(u.ID, "scheduled", rand.Text(), x)
		default:
			if !open {
				problem = "This change has no open schedule."
				return nil
			}
			x := schedules[si]
			x.State, x.Last = "cancelled", reason
			result = x
			return t.Append(u.ID, "unscheduled", rand.Text(), map[string]string{"ID": id, "Revision": revision, "Reason": reason})
		}
	})
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	if problem != "" {
		send(w, 409, problem)
		return
	}
	send(w, 200, result)
}

// scheduler advances due changes at one site. It holds no state of its own, so
// a restart continues from the stored history.
func (s *Server) scheduler(ctx context.Context, slot chan struct{}, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		select {
		case slot <- struct{}{}:
			if err := s.runDue(ctx, time.Now()); err != nil {
				slog.Warn("scheduled changes waiting", "site", s.Provider.Scope.Site, "problem", err.Error())
			}
			<-slot
		default: // The site is busy. Look again at the next tick.
		}
	}
}

func (s *Server) runDue(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := s.DB.Alone(ctx); err != nil {
		return errors.New("a worker holds this site, or the database is unavailable")
	}
	var list []ddi.Schedule
	var hold string
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var e error
		if _, list, e = t.Windows(); e != nil {
			return e
		}
		hold, e = blocked(t, now)
		return e
	})
	if err != nil {
		return errors.New("history or database unavailable")
	}
	for _, x := range list {
		note := func(result, reason string) error {
			return s.DB.Do(ctx, true, func(t *store.Tx) error {
				return t.Append(x.By, "schedule-result", rand.Text(), map[string]string{"ID": x.ID, "Revision": x.Revision, "Result": result, "Reason": reason})
			})
		}
		if x.Expired(now) {
			result, reason := "missed", "The window closed before this change started. It will not run late."
			if x.Attempts > 0 {
				result, reason = "stopped", "The window closed before this change finished. Check its state."
			} else {
				var waits string
				if err := s.DB.Do(ctx, false, func(t *store.Tx) (e error) { waits, _, e = needs(t, x); return e }); err != nil {
					return err
				}
				if waits != "" {
					reason += " At the end, " + waits + "."
				}
			}
			if err := note(result, reason); err != nil {
				return err
			}
			continue
		}
		if !x.Due(now) {
			continue
		}
		// The person who scheduled it must still be an operator here.
		var allowed bool
		if err := s.DB.Do(ctx, false, func(t *store.Tx) (e error) { allowed, e = s.mayStillOperate(t, x.By, now); return e }); err != nil {
			return err
		}
		if !allowed {
			if err := note("stopped", "The operator who scheduled this change no longer has that role, or did not sign in during the last 30 days."); err != nil {
				return err
			}
			continue
		}
		if x.Attempts >= ddi.ScheduleRetries {
			if err := note("stopped", "Every attempt failed. Check the change and apply it by hand. Last result: "+x.Last); err != nil {
				return err
			}
			continue
		}
		if hold != "" && x.Attempts == 0 {
			continue
		}
		// Check the needs and count the attempt before any provider call.
		var job store.Work
		var waits, result, ended string
		var broken bool
		if err := s.DB.Do(ctx, true, func(t *store.Tx) (e error) {
			if job, e = t.Work(x.ID); e != nil {
				return e
			}
			if x.Attempts == 0 {
				if waits, broken, e = needs(t, x); e != nil {
					return e
				}
			}
			switch {
			case job.Revision != x.Revision:
				result, ended = "stopped", "This change was replaced after it was scheduled."
			case job.State == "retired":
				result, ended = "finished", "State retired"
			case broken:
				result, ended = "stopped", "It can no longer start, because "+waits+"."
			case waits != "":
				return nil
			}
			if result != "" {
				return t.Append(x.By, "schedule-result", rand.Text(), map[string]string{"ID": x.ID, "Revision": x.Revision, "Result": result, "Reason": ended})
			}
			return t.Append(x.By, "schedule-run", rand.Text(), map[string]string{"ID": x.ID, "Revision": x.Revision})
		}); err != nil {
			return err
		}
		if waits != "" || result != "" {
			continue
		}
		var code int
		var reason string
		if job.Plan.Retirement != nil {
			job, _, code, reason = s.removal(ctx, "/v1/withdraw", x.ID, x.Revision, "", x.By)
		} else {
			job, code, reason = s.execute(ctx, x.ID, x.Revision, x.By)
		}
		slog.Info("scheduled change", "site", s.Provider.Scope.Site, "change", x.ID, "attempt", x.Attempts+1, "status", code)
		if code == 200 {
			result, reason = "finished", "State "+job.State
		}
		if err := note(result, reason); err != nil {
			return err
		}
	}
	return nil
}
