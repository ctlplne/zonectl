package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type Submission struct {
	ID, Revision string
	Request      ddi.Request
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,80}$`)

func (s *Server) plan(ctx context.Context, t *store.Tx, id string, request ddi.Request, actor string) (ddi.Plan, error) {
	var prior ddi.Snapshot
	if err := t.Latest("refresh", &prior); err != nil {
		return ddi.Plan{}, errors.New("import a plan before requesting an address")
	}
	existing, err := t.Claims(id)
	if err != nil {
		return ddi.Plan{}, errors.New("cannot read protected claims")
	}
	snap := s.Provider.Collect(ctx, prior.Plan)
	return ddi.Propose(snap, s.Delegated, existing, request, actor, id, time.Now())
}
func original(p ddi.Plan) ddi.Request {
	return ddi.Request{Name: p.Claim.Name, Device: p.Claim.Device, Owner: p.Claim.Owner, Reason: p.Reason, RetireOn: p.RetireOn}
}
func (s *Server) change(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	approve := r.URL.Path == "/v1/approve"
	if (approve && u.Role != "approver") || (!approve && u.Role != "requester") {
		send(w, 403, "Use the separate requester or approver identity for this action.")
		return
	}
	var body Submission
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF || !validID.MatchString(body.ID) {
		send(w, 400, "Use a stable request ID with 8 to 80 letters, digits, hyphens or underscores.")
		return
	}
	var result store.Work
	var problem string
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		current, e := t.Work(body.ID)
		if errors.Is(e, pgx.ErrNoRows) && !approve {
			plan, e := s.plan(ctx, t, body.ID, body.Request, u.ID)
			if e != nil {
				problem = e.Error()
				return nil
			}
			result, e = t.Propose(plan)
			return e
		}
		if errors.Is(e, pgx.ErrNoRows) {
			problem = "No matching proposal."
			return nil
		}
		if e != nil {
			return e
		}
		result = current
		if !approve {
			req := body.Request
			req.Name, _ = ddi.Host(req.Name)
			req.Device, _ = ddi.MAC(req.Device)
			if current.Plan.Requester != u.ID || req != original(current.Plan) {
				problem = "Request ID was used for another proposal."
			}
			return nil
		}
		if current.Plan.Requester == u.ID || body.Revision != current.Revision || ddi.Fingerprint(current.Plan) != body.Revision {
			problem = "Requires a second user and the exact plan revision."
			return nil
		}
		if current.State == "approved" {
			return nil
		}
		if current.State != "proposed" {
			problem = "Plan is no longer pending approval."
			return nil
		}
		fresh, e := s.plan(ctx, t, body.ID, original(current.Plan), current.Plan.Requester)
		if e != nil || ddi.Fingerprint(fresh) != current.Revision {
			problem = "Prerequisites changed or became unavailable. Reconcile before approving."
			return nil
		}
		return t.Transition(&result, u.ID, "approved")
	})
	if err != nil {
		send(w, 409, "Claim could not be committed. Refresh the inventory.")
		return
	}
	if problem != "" {
		send(w, 409, problem)
		return
	}
	send(w, 200, result)
}
