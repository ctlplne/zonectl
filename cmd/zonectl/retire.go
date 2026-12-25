// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

func (s *Server) retire(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	action := r.URL.Path
	role := map[string]string{"/v1/retire": "requester", "/v1/review": "approver", "/v1/withdraw": "operator", "/v1/release": "operator"}[action]
	if u.Role != role {
		send(w, 403, "Use the authorized retirement role.")
		return
	}
	var in struct{ ID, Revision, Reason string }
	var reason *string
	if action == "/v1/retire" {
		reason = &in.Reason
	}
	if !readDecision(r.Body, &in.ID, &in.Revision, reason) || len(in.Reason) > 500 {
		send(w, 400, "Supply ID, Revision and, only when requesting retirement, a Reason of up to 500 bytes.")
		return
	}
	job, hold, code, problem := s.removal(ctx, action, in.ID, in.Revision, in.Reason, u.ID)
	if code != 200 {
		send(w, code, problem)
		return
	}
	send(w, 200, struct {
		store.Work
		Hold ddi.Hold
	}{job, hold})
}

// removal takes one retirement step for a person, or for their schedule.
func (s *Server) removal(ctx context.Context, action, id, revision, reason, actor string) (store.Work, ddi.Hold, int, string) {
	var job store.Work
	var hold ddi.Hold
	writer, e := s.Provider.Writer(s.Execution)
	if e != nil || s.HoldSeconds < 1 {
		return job, hold, 403, "Retirement policy and exclusive authority required."
	}
	file, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return job, hold, 503, "Writer lock unavailable."
	}
	defer file.Close()
	if syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return job, hold, 409, "Writer busy."
	}
	note := s.notesAt(s.Execution.Lock)
	for range 12 {
		if !s.Provider.CaughtUp(ctx, transferWait) {
			return job, hold, 409, behindText
		}
		if action == "/v1/withdraw" {
			if e := writer.Joined(ctx); e != nil {
				return job, hold, 409, sentence(e.Error()) + " Nothing more was written."
			}
		}
		var snap ddi.Snapshot
		var turn ddi.Turn
		var dispatch, frozen string
		var mark store.Mark
		done := false
		e = s.DB.Do(ctx, true, func(t *store.Tx) error {
			var err error
			job, err = t.Work(id)
			if err != nil || job.Revision != revision || job.Revision != ddi.Fingerprint(job.Plan) {
				return ddi.ErrDrift
			}
			p := job.Plan
			if err := t.RequireClaim(p); err != nil {
				return err
			}
			if frozen, err = note.older(t); err != nil || frozen != "" {
				return err
			}
			if snap, err = s.aside(t, s.Provider.Collect(ctx, []ddi.Assignment{p.Claim}), id); err != nil {
				return err
			}
			now := time.Now()
			switch action {
			case "/v1/retire":
				if job.State != "verified" || !same(p.Requester, actor) {
					return ddi.ErrDrift
				}
				network, err := t.VerifiedNetwork(p.ID)
				if err != nil {
					return err
				}
				newPlan, err := ddi.Retire(p, snap, network, reason, s.HoldSeconds, now)
				if err != nil {
					return err
				}
				done = true
				return t.Retire(&job, newPlan, actor)
			}
			n, err := p.Removed(snap, now)
			if err != nil {
				return err
			}
			switch action {
			case "/v1/review":
				if same(p.Requester, actor) || job.State != "retire-proposed" || n != 0 {
					return ddi.ErrDrift
				}
				done = true
				return t.Transition(&job, actor, "retire-approved")
			case "/v1/release":
				if n != 3 || job.State != "on-hold" {
					return ddi.ErrDrift
				}
				hold, err = t.Hold(p.ID)
				if err != nil || hold.ID != p.ID {
					return ddi.ErrDrift
				}
				var ready bool
				hold, ready = p.UpdateHold(hold, snap, now)
				if err = t.Append(actor, "hold", rand.Text(), hold); err != nil {
					return err
				}
				if err = t.Append(actor, "reuse-check", rand.Text(), map[string]any{"ID": p.ID, "Snapshot": snap}); err != nil {
					return err
				}
				done = true
				if ready {
					return t.Release(&job, actor)
				}
				return nil
			}
			if n == 0 || job.State == "retire-approved" {
				if frozen, err = startable(t, id, now); err != nil || frozen != "" {
					return err
				}
			}
			// A step that somebody else has done already is passed over.
			next := ""
			switch job.State {
			case "retire-approved":
				next = "withdrawing-A"
			case "withdrawing-A":
				if n == 0 {
					dispatch = "remove-A"
				} else {
					next = "withdrawing-PTR"
				}
			case "withdrawing-PTR":
				if n == 1 {
					dispatch = "remove-PTR"
				} else if n > 1 {
					next = "unreserving"
				}
			case "unreserving":
				if n == 2 {
					dispatch, turn = "remove-reservation", snap.Turn(ddi.Unreserved(p.Claim))
				} else if n == 3 {
					next = "persisting-retirement"
				}
			case "persisting-retirement":
				if n == 3 {
					dispatch = "persist-removal"
				} else if n == 2 {
					// Kea started again before it had kept the removal.
					dispatch, turn = "remove-reservation", snap.Turn(ddi.Unreserved(p.Claim))
				}
			case "removed":
				if n != 3 {
					return ddi.ErrDrift
				}
				hold, _ = p.UpdateHold(ddi.Hold{}, snap, now)
				if err = t.Append(actor, "hold", rand.Text(), hold); err != nil {
					return err
				}
				next = "on-hold"
				done = true
			case "on-hold":
				hold, err = t.Hold(p.ID)
				done = true
				return err
			}
			if next != "" {
				if err = t.Append(actor, "retirement-readback", rand.Text(), map[string]any{"ID": p.ID, "Snapshot": snap}); err != nil {
					return err
				}
				return t.Transition(&job, actor, next)
			}
			if dispatch == "" {
				return errors.New("unexpected retirement step")
			}
			if err := t.Append(actor, "dispatch", rand.Text(), intent(id, revision, dispatch, turn)); err != nil {
				return err
			}
			mark, err = t.Mark()
			return err
		})
		if e != nil {
			return job, hold, 409, "Retirement stopped. Check the approval, reservation, DNS sets and observer coverage."
		}
		if frozen != "" {
			return job, hold, 409, frozen
		}
		if done {
			return job, hold, 200, ""
		}
		if dispatch != "" && note.write(mark) != nil {
			return job, hold, 503, noteFailed
		}
		switch dispatch {
		case "remove-A":
			e = writer.Withdraw(ctx, job.Plan.Retirement.Forward)
		case "remove-PTR":
			e = writer.Withdraw(ctx, job.Plan.Retirement.Reverse)
		case "remove-reservation":
			var side provider.Config
			if side, e = writer.At(ctx, turn); e == nil {
				e = side.Unreserve(ctx, job.Plan, turn.Digest)
			}
		case "persist-removal":
			e = writer.Persist(ctx)
		default:
			continue
		}
		event := "accepted"
		if e != nil {
			event = "uncertain"
		}
		recordErr := s.DB.Do(ctx, true, func(t *store.Tx) error {
			body := stepResult(id, dispatch, turn, e)
			body["Retirement"] = "yes"
			if err := t.Append(actor, event, rand.Text(), body); err != nil {
				return err
			}
			if dispatch == "persist-removal" && event == "accepted" {
				return t.Transition(&job, actor, "removed")
			}
			return nil
		})
		if e != nil || recordErr != nil {
			return job, hold, 409, unclear(dispatch, e) + "Correct the cause, then check the live state and retry."
		}
	}
	return job, hold, 409, "Retirement pending. Reconcile the live data."
}
