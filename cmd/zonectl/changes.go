// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type proposal struct {
	ID      string
	Request ddi.Request
}

// errNoPlan tells a requester who can help.
var errNoPlan = errors.New("this site has no saved address plan yet. Ask a network operator to compare the plan and select Save observations")

var validID = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,80}$`)

// planInputs rebuilds the inputs for an allocation. Set live before a change
// starts. Once a write was dispatched, an external plan edit must not strand it.
func (s *Server) planInputs(ctx context.Context, t *store.Tx, except string, live bool) (ddi.Snapshot, []ddi.Assignment, error) {
	var prior ddi.Snapshot
	if err := t.Latest("refresh", &prior); err != nil {
		return ddi.Snapshot{}, nil, errNoPlan
	}
	existing, err := t.Claims(except)
	if err != nil {
		return ddi.Snapshot{}, nil, errors.New("cannot read protected claims")
	}
	var ipam *ddi.IPAM
	switch {
	case prior.IPAM != nil && prior.IPAM.Source.System != s.Provider.PlanSystem():
		return ddi.Snapshot{}, nil, errors.New("the saved plan came from " + prior.IPAM.Source.System + ". Save a new plan for this site")
	case s.Provider.PlanSystem() != "" && live:
		if ipam, err = s.livePlan(ctx, prior.IPAM); err != nil {
			return ddi.Snapshot{}, nil, err
		}
	}
	snap := s.Provider.CollectServices(ctx, prior.Plan)
	snap.IPAM = ipam
	return snap, existing, nil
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
	var body proposal
	var revision string
	if approve {
		if !readDecision(r.Body, &body.ID, &revision, nil) {
			send(w, 400, "Supply only ID and the exact 64-character revision.")
			return
		}
	} else if !readProposal(r.Body, &body.ID, &body.Request) {
		send(w, 400, "Supply one ID and a complete device request. IDs use 8 to 80 letters, digits, hyphens or underscores.")
		return
	}
	var result store.Work
	var problem string
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		current, e := t.Work(body.ID)
		if errors.Is(e, pgx.ErrNoRows) && !approve {
			snap, claims, e := s.planInputs(ctx, t, "", true)
			if e != nil {
				problem = e.Error()
				return nil
			}
			plan, e := ddi.Propose(snap, s.Delegated, claims, body.Request, u.ID, body.ID, time.Now())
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
			req.Device, _ = s.Provider.Scope.Identifier(req.Device)
			if !same(current.Plan.Requester, u.ID) || req != original(current.Plan) {
				problem = "Request ID was used for another proposal."
			}
			return nil
		}
		if same(current.Plan.Requester, u.ID) || revision != current.Revision || ddi.Fingerprint(current.Plan) != revision {
			problem = "Requires a second user and the exact plan revision."
			return nil
		}
		if err := t.RequireClaim(current.Plan); err != nil {
			return err
		}
		if current.State == "approved" {
			return nil
		}
		if current.State != "proposed" {
			problem = "Plan is no longer pending approval."
			return nil
		}
		snap, other, e := s.planInputs(ctx, t, body.ID, true)
		if e != nil || current.Plan.Revalidate(snap, s.Delegated, other, time.Now()) != nil {
			problem = "Prerequisites changed or became unavailable. Reconcile before approving."
			return nil
		}
		return t.Transition(&result, u.ID, "approved")
	})
	if held := (store.Held{}); errors.As(err, &held) {
		send(w, 409, sentence(held.Error()))
		return
	}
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
