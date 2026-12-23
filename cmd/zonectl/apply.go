package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// Apply advances a single-site job. A retry always re-reads the live state.
// Each dispatch intent commits before its provider call, including persistence.
func (s *Server) apply(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	writer, e := s.Provider.Writer(s.Execution)
	if u.Role != "operator" || e != nil {
		send(w, 403, "Requires an operator and exclusive execution grant.")
		return
	}
	var body Submission
	if json.NewDecoder(r.Body).Decode(&body) != nil || !validID.MatchString(body.ID) {
		send(w, 400, "Expected an approved ID and revision.")
		return
	}
	lock, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		send(w, 503, "Writer lock unavailable.")
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		send(w, 409, "Another writer is active.")
		return
	}
	var job store.Work
	for range 10 {
		var snap ddi.Snapshot
		var dispatch string
		var issue string
		e = s.DB.Do(ctx, true, func(t *store.Tx) error {
			var err error
			job, err = t.Work(body.ID)
			if err != nil {
				return err
			}
			if job.Revision != body.Revision || ddi.Fingerprint(job.Plan) != body.Revision {
				return errors.New("revision changed")
			}
			if job.State == "awaiting-observation" || job.State == "verified" {
				return nil
			}
			if job.State == "proposed" {
				return errors.New("not approved")
			}
			var last ddi.Snapshot
			if err = t.Latest("refresh", &last); err != nil {
				return err
			}
			other, err := t.Claims(job.Plan.ID)
			if err != nil {
				return err
			}
			snap = s.Provider.Collect(ctx, last.Plan)
			n, err := ddi.Progress(job.Plan, snap, s.Delegated, other, time.Now())
			if err != nil {
				issue = err.Error()
				return t.Append(u.ID, "conflict", rand.Text(), map[string]string{"ID": body.ID, "Reason": issue})
			}
			next := ""
			switch job.State {
			case "approved":
				if n == 0 {
					next = "reserving"
				}
			case "reserving":
				if n == 0 {
					dispatch = "config-set"
				} else if n == 1 {
					next = "persisting"
				}
			case "persisting":
				if n == 1 {
					dispatch = "config-write"
				}
			case "publishing-A":
				if n == 1 {
					dispatch = "A"
				} else if n == 2 {
					next = "publishing-PTR"
				}
			case "publishing-PTR":
				if n == 2 {
					dispatch = "PTR"
				} else if n == 3 {
					next = "awaiting-observation"
				}
			}
			if next != "" {
				if err := t.Append(u.ID, "readback", rand.Text(), map[string]any{"ID": body.ID, "Completed": n, "Sources": snap.Sources, "Network": snap.Network, "Records": snap.Records}); err != nil {
					return err
				}
				return t.Transition(&job, u.ID, next)
			}
			if dispatch == "" {
				return errors.New("unexpected provider state")
			}
			return t.Append(u.ID, "dispatch", rand.Text(), map[string]string{"ID": body.ID, "Revision": body.Revision, "Action": dispatch, "Key": body.Revision + "/" + dispatch})
		})
		if e != nil {
			send(w, 409, "Check the approved revision and provider state before retrying.")
			return
		}
		if issue != "" {
			send(w, 409, issue)
			return
		}
		if job.State == "awaiting-observation" || job.State == "verified" {
			send(w, 200, job)
			return
		}
		a := job.Plan.Claim
		switch dispatch {
		case "config-set":
			e = writer.Reserve(ctx, a, snap.Network.ConfigDigest)
		case "config-write":
			e = writer.Persist(ctx)
		case "A", "PTR":
			e = writer.Publish(ctx, a, dispatch == "PTR")
		default:
			continue
		}
		result := "accepted"
		if e != nil {
			result = "uncertain"
		}
		recordErr := s.DB.Do(ctx, true, func(t *store.Tx) error {
			if er := t.Append(u.ID, result, rand.Text(), map[string]string{"ID": body.ID, "Action": dispatch}); er != nil {
				return er
			}
			if result == "accepted" && dispatch == "config-write" {
				return t.Transition(&job, u.ID, "publishing-A")
			}
			return nil
		})
		if e != nil || recordErr != nil {
			send(w, 409, "Uncertain "+dispatch+" result. Retry this revision to reconcile live state.")
			return
		}
	}
	send(w, 409, "Execution limit reached. Inspect the latest readback.")
}
