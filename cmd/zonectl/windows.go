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
	var want fields
	var allowed []string
	switch r.URL.Path {
	case "/v1/freeze":
		want, allowed = fields{"ID": &id, "From": &from, "Until": &until, "Reason": &reason}, []string{"operator", "approver"}
	case "/v1/unfreeze":
		// A separate person from the operator who applies changes.
		want, allowed = fields{"ID": &id, "Reason": &reason}, []string{"approver"}
	case "/v1/schedule":
		want, allowed = fields{"ID": &id, "Revision": &revision, "Start": &from, "Until": &until}, []string{"operator"}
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
		open := si >= 0 && (schedules[si].State == "waiting" || schedules[si].State == "running")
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
			if open {
				if schedules[si].Start != x.Start || schedules[si].Until != x.Until {
					problem = "This change already has a schedule. Cancel it first."
				}
				result = schedules[si]
				return nil
			}
			if job.Revision != revision || job.State != "approved" {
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
		// Count the attempt before any provider call.
		if err := s.DB.Do(ctx, true, func(t *store.Tx) error {
			return t.Append(x.By, "schedule-run", rand.Text(), map[string]string{"ID": x.ID, "Revision": x.Revision})
		}); err != nil {
			return err
		}
		job, code, reason := s.execute(ctx, x.ID, x.Revision, x.By)
		slog.Info("scheduled change", "site", s.Provider.Scope.Site, "change", x.ID, "attempt", x.Attempts+1, "status", code)
		result := ""
		if code == 200 {
			result, reason = "finished", "State "+job.State
		}
		if err := note(result, reason); err != nil {
			return err
		}
	}
	return nil
}
