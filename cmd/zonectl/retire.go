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
	if !readDecision(r.Body, &in.ID, &in.Revision, reason) {
		send(w, 400, "Supply ID, Revision and a Reason only when requesting retirement.")
		return
	}
	writer, e := s.Provider.Writer(s.Execution)
	if e != nil || s.HoldSeconds < 1 {
		send(w, 403, "Retirement policy and exclusive authority required.")
		return
	}
	file, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		send(w, 503, "Writer lock unavailable.")
		return
	}
	defer file.Close()
	if syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		send(w, 409, "Writer busy.")
		return
	}
	var job store.Work
	var hold ddi.Hold
	for range 10 {
		var snap ddi.Snapshot
		var dispatch, frozen string
		done := false
		e = s.DB.Do(ctx, true, func(t *store.Tx) error {
			var err error
			job, err = t.Work(in.ID)
			if err != nil || job.Revision != in.Revision || job.Revision != ddi.Fingerprint(job.Plan) {
				return ddi.ErrDrift
			}
			p := job.Plan
			if err := t.RequireClaim(p); err != nil {
				return err
			}
			snap = s.Provider.Collect(ctx, []ddi.Assignment{p.Claim})
			now := time.Now()
			switch action {
			case "/v1/retire":
				if job.State != "verified" || !same(p.Requester, u.ID) {
					return ddi.ErrDrift
				}
				network, err := t.VerifiedNetwork(p.ID)
				if err != nil {
					return err
				}
				newPlan, err := ddi.Retire(p, snap, network, in.Reason, s.HoldSeconds, now)
				if err != nil {
					return err
				}
				done = true
				return t.Retire(&job, newPlan, u.ID)
			}
			n, err := p.Removed(snap, now)
			if err != nil {
				return err
			}
			switch action {
			case "/v1/review":
				if same(p.Requester, u.ID) || job.State != "retire-proposed" || n != 0 {
					return ddi.ErrDrift
				}
				done = true
				return t.Transition(&job, u.ID, "retire-approved")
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
				if err = t.Append(u.ID, "hold", rand.Text(), hold); err != nil {
					return err
				}
				if err = t.Append(u.ID, "reuse-check", rand.Text(), map[string]any{"ID": p.ID, "Snapshot": snap}); err != nil {
					return err
				}
				done = true
				if ready {
					return t.Release(&job, u.ID)
				}
				return nil
			}
			if n == 0 {
				if frozen, err = blocked(t, now); err != nil || frozen != "" {
					return err
				}
			}
			next := ""
			switch job.State {
			case "retire-approved":
				if n == 0 {
					next = "withdrawing-A"
				}
			case "withdrawing-A":
				if n == 0 {
					dispatch = "remove-A"
				} else if n == 1 {
					next = "withdrawing-PTR"
				}
			case "withdrawing-PTR":
				if n == 1 {
					dispatch = "remove-PTR"
				} else if n == 2 {
					next = "unreserving"
				}
			case "unreserving":
				if n == 2 {
					dispatch = "remove-reservation"
				} else if n == 3 {
					next = "persisting-retirement"
				}
			case "persisting-retirement":
				if n == 3 {
					dispatch = "persist-removal"
				}
			case "removed":
				if n != 3 {
					return ddi.ErrDrift
				}
				hold, _ = p.UpdateHold(ddi.Hold{}, snap, now)
				if err = t.Append(u.ID, "hold", rand.Text(), hold); err != nil {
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
				if err = t.Append(u.ID, "retirement-readback", rand.Text(), map[string]any{"ID": p.ID, "Snapshot": snap}); err != nil {
					return err
				}
				return t.Transition(&job, u.ID, next)
			}
			if dispatch == "" {
				return errors.New("unexpected retirement step")
			}
			return t.Append(u.ID, "dispatch", rand.Text(), map[string]string{"ID": in.ID, "Revision": in.Revision, "Action": dispatch, "Key": in.Revision + "/" + dispatch})
		})
		if e != nil {
			send(w, 409, "Retirement stopped. Check the approval, reservation, DNS sets and observer coverage.")
			return
		}
		if frozen != "" {
			send(w, 409, frozen)
			return
		}
		if done {
			send(w, 200, struct {
				store.Work
				Hold ddi.Hold
			}{job, hold})
			return
		}
		switch dispatch {
		case "remove-A":
			e = writer.Withdraw(ctx, job.Plan.Retirement.Forward)
		case "remove-PTR":
			e = writer.Withdraw(ctx, job.Plan.Retirement.Reverse)
		case "remove-reservation":
			e = writer.Unreserve(ctx, job.Plan, snap.Network.ConfigDigest)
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
			if err := t.Append(u.ID, event, rand.Text(), map[string]string{"ID": in.ID, "Action": dispatch}); err != nil {
				return err
			}
			if dispatch == "persist-removal" && event == "accepted" {
				return t.Transition(&job, u.ID, "removed")
			}
			return nil
		})
		if e != nil || recordErr != nil {
			send(w, 409, "Uncertain "+dispatch+" result. Check live state and retry.")
			return
		}
	}
	send(w, 409, "Retirement pending. Reconcile the live data.")
}
