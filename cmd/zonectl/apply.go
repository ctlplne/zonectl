// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"os"
	"slices"
	"syscall"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

// transferWait bounds the wait for a zone transfer before the next step.
const transferWait = 8 * time.Second

const behindText = "The secondary name server does not have the latest zone yet. Nothing more was written. Check its transfers, then try again."

// Apply advances a single-site job. A retry always re-reads the live state.
// Each dispatch intent commits before its provider call, including persistence.
func (s *Server) apply(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if _, e := s.Provider.Writer(s.Execution); u.Role != "operator" || e != nil {
		send(w, 403, "Requires an operator and exclusive execution grant.")
		return
	}
	var body decision
	if !readDecision(r.Body, &body.ID, &body.Revision, nil) {
		send(w, 400, "Expected an approved ID and revision.")
		return
	}
	job, code, problem := s.execute(ctx, body.ID, body.Revision, u.ID)
	if code != 200 {
		send(w, code, problem)
		return
	}
	send(w, 200, job)
}

// execute advances one approved change for a person or for their schedule.
func (s *Server) execute(ctx context.Context, id, revision, actor string) (store.Work, int, string) {
	var job store.Work
	writer, e := s.Provider.Writer(s.Execution)
	if e != nil {
		return job, 403, "Requires an operator and exclusive execution grant."
	}
	lock, e := os.OpenFile(s.Execution.Lock, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return job, 503, "Writer lock unavailable."
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return job, 409, "Another writer is active."
	}
	note := s.notesAt(s.Execution.Lock)
	checked := s.Provider.PlanSystem() == "" // the external address plan was read in this run
	for range 12 {                           // every step is written, read again and passed
		if !s.Provider.CaughtUp(ctx, transferWait) {
			return job, 409, behindText
		}
		if e := writer.Joined(ctx); e != nil {
			return job, 409, sentence(e.Error()) + " Nothing more was written."
		}
		var snap ddi.Snapshot
		var dispatch string
		var turn ddi.Turn
		var issue, hold string
		var mark store.Mark
		e = s.DB.Do(ctx, true, func(t *store.Tx) error {
			var err error
			job, err = t.Work(id)
			if err != nil {
				return err
			}
			if job.Revision != revision || ddi.Fingerprint(job.Plan) != revision {
				return errors.New("revision changed")
			}
			if err := t.RequireClaim(job.Plan); err != nil {
				return err
			}
			if hold, err = note.older(t); err != nil || hold != "" {
				return err
			}
			if job.State == "awaiting-observation" || job.State == "verified" {
				return nil
			}
			if job.State == "proposed" {
				return errors.New("not approved")
			}
			n := 0
			look := func(live bool) error {
				inputs, other, e := s.planInputs(ctx, t, job.Plan.ID, live)
				if e != nil {
					hold = sentence(e.Error())
					return nil
				}
				if snap, e = s.aside(t, inputs, id); e != nil {
					return e
				}
				checked = checked || live
				n, e = ddi.Progress(job.Plan, snap, s.Delegated, other, time.Now())
				return e
			}
			err = look(job.State == "approved")
			if err == nil && hold == "" && n == 0 && !checked {
				// An earlier run ended before its first write. Until that write,
				// someone can give the address away in the external plan.
				err = look(true)
			}
			if hold != "" {
				return nil
			}
			if err != nil {
				issue = err.Error()
				return t.Append(actor, "conflict", rand.Text(), map[string]string{"ID": id, "Reason": issue})
			}
			// Nothing was written yet, so a freeze can still stop this change.
			if n == 0 && !(job.State != "approved" && snap.Anywhere(ddi.Reserved(job.Plan.Claim))) {
				if hold, err = startable(t, id, time.Now()); err != nil || hold != "" {
					return err
				}
			}
			next := ""
			switch job.State {
			case "approved":
				if n == 0 {
					next = "reserving"
				}
			case "reserving":
				if n == 0 {
					dispatch, turn = "config-set", snap.Turn(ddi.Reserved(job.Plan.Claim))
				} else if n == 1 {
					next = "persisting"
				}
			case "persisting":
				if n == 1 {
					dispatch = "config-write"
				} else if n == 0 {
					// Kea started again before it had kept the reservation.
					dispatch, turn = "config-set", snap.Turn(ddi.Reserved(job.Plan.Claim))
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
				if err := t.Append(actor, "readback", rand.Text(), map[string]any{"ID": id, "Completed": n, "Sources": snap.Sources, "Network": snap.Network, "Peer": snap.Peer, "Records": snap.Records}); err != nil {
					return err
				}
				return t.Transition(&job, actor, next)
			}
			if dispatch == "" {
				issue = "a step that was done and confirmed is no longer there. Someone changed the services outside zonectl. Compare the reservation and both records with this change, and bring back what is missing"
				return t.Append(actor, "conflict", rand.Text(), map[string]string{"ID": id, "Reason": issue})
			}
			if err := t.Append(actor, "dispatch", rand.Text(), intent(id, revision, dispatch, turn)); err != nil {
				return err
			}
			mark, err = t.Mark()
			return err
		})
		if e != nil {
			return job, 409, "Check the approved revision and provider state before retrying."
		}
		if hold != "" {
			return job, 409, hold
		}
		if issue != "" {
			return job, 409, sentence(issue)
		}
		if job.State == "awaiting-observation" || job.State == "verified" {
			return job, 200, ""
		}
		if dispatch != "" && note.write(mark) != nil {
			return job, 503, noteFailed
		}
		a := job.Plan.Claim
		switch dispatch {
		case "config-set":
			var side provider.Config
			if side, e = writer.At(ctx, turn); e == nil {
				e = side.Reserve(ctx, a, turn.Digest)
			}
		case "config-write":
			e = writer.Persist(ctx)
		case "A", "PTR":
			e = writer.Publish(ctx, a, dispatch == "PTR", job.Plan.TTL())
		default:
			continue
		}
		result := "accepted"
		if e != nil {
			result = "uncertain"
		}
		recordErr := s.DB.Do(ctx, true, func(t *store.Tx) error {
			if er := t.Append(actor, result, rand.Text(), stepResult(id, dispatch, turn, e)); er != nil {
				return er
			}
			if result == "accepted" && dispatch == "config-write" {
				return t.Transition(&job, actor, "publishing-A")
			}
			return nil
		})
		if e != nil || recordErr != nil {
			return job, 409, unclear(dispatch, e) + "Correct the cause and retry this revision. It reads the live state first and repeats only what is missing."
		}
	}
	return job, 409, "Execution limit reached. Inspect the latest readback."
}

// aside leaves out what other changes have brought to only one server of a pair.
func (s *Server) aside(t *store.Tx, snap ddi.Snapshot, except string) (ddi.Snapshot, error) {
	under, err := s.halfway(t)
	return snap.Aside(others(under, except)), err
}

// halfway lists the changes that can have reached one server of a pair only.
func (s *Server) halfway(t *store.Tx) ([]store.Work, error) {
	if s.Provider.PeerSocket == "" {
		return nil, nil
	}
	list, err := t.Brief()
	return slices.DeleteFunc(list, func(w store.Work) bool { return w.State != "reserving" && w.State != "unreserving" }), err
}

func others(list []store.Work, except string) (out []ddi.Assignment) {
	for _, w := range list {
		if w.Plan.ID != except {
			out = append(out, w.Plan.Claim)
		}
	}
	return out
}

// intent is the history entry before a step goes to a provider.
func intent(id, revision, step string, turn ddi.Turn) map[string]string {
	out := map[string]string{"ID": id, "Revision": revision, "Action": step, "Key": revision + "/" + step}
	if turn.Server != "" { // one of a pair
		out["Server"] = turn.Server
		out["Key"] += "/" + turn.Server
	}
	return out
}

// stepResult is the history entry of one step at a provider.
func stepResult(id, step string, turn ddi.Turn, err error) map[string]string {
	out := map[string]string{"ID": id, "Action": step}
	if turn.Server != "" {
		out["Server"] = turn.Server
	}
	if err != nil {
		out["Reason"] = err.Error()
	}
	return out
}

// unclear tells the operator what the provider said about a step.
func unclear(step string, err error) string {
	if err == nil {
		return "Uncertain " + step + " result. The history could not be stored. "
	}
	return "Uncertain " + step + " result. " + ddi.Sentence(err.Error()) + " "
}
