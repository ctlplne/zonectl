// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// cancel ends a request before anything was written and frees its claim. The
// requester can take back a request and an approver can reject it.
func (s *Server) cancel(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != "requester" && u.Role != "approver" {
		send(w, 403, "Only the requester or an approver can cancel a request.")
		return
	}
	var in struct{ ID, Revision, Reason string }
	if !readDecision(r.Body, &in.ID, &in.Revision, &in.Reason) || len(in.Reason) > 500 {
		send(w, 400, "Supply ID, Revision and a Reason of 1 to 500 bytes.")
		return
	}
	var job store.Work
	var problem string
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		var e error
		job, e = t.Work(in.ID)
		if errors.Is(e, pgx.ErrNoRows) || e == nil && u.Role == "requester" && !same(job.Plan.Requester, u.ID) {
			problem = "No matching request."
			return nil
		}
		if e != nil {
			return e
		}
		if job.Revision != in.Revision {
			problem = "This is not the current revision."
			return nil
		}
		if job.State == "cancelled" {
			return nil
		}
		// Every write is preceded by a stored move out of these two states.
		if job.State != "proposed" && job.State != "approved" {
			problem = "This change already started. Finish it, then request retirement."
			return nil
		}
		return t.Cancel(&job, u.ID, in.Reason)
	})
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	if problem != "" {
		send(w, 409, problem)
		return
	}
	send(w, 200, job)
}

// device compares one change with the providers now. Any role may ask.
func (s *Server) device(ctx context.Context, id string) (ddi.DeviceCheck, error) {
	var job store.Work
	var seen []ddi.Elsewhere
	if err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var e error
		if job, e = t.Work(id); e != nil {
			return e
		}
		seen, e = t.Sightings(job.Plan.Names())
		return e
	}); err != nil {
		return ddi.DeviceCheck{}, err
	}
	if job.State == "cancelled" || job.State == "retired" || job.State == ddi.Superseded {
		return ddi.DeviceCheck{ID: job.Plan.ID, State: job.State, Revision: job.Revision, Name: job.Plan.Claim.Name, Address: job.Plan.Claim.Address, Device: job.Plan.Claim.Device, Checked: time.Now().UTC(), Complete: true, Drift: []string{}, Elsewhere: []ddi.Elsewhere{}}, nil
	}
	snap := s.Provider.Collect(ctx, []ddi.Assignment{job.Plan.Claim})
	out := job.Plan.Check(job.State, snap, time.Now())
	if len(seen) > 0 {
		out.Elsewhere = job.Plan.Compare(seen, time.Now())
	}
	return out, nil
}
