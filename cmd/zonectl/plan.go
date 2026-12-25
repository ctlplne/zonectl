// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type planReport struct {
	Plan    ddi.IPAM
	Saved   string
	Changes []ddi.IPAMChange
}

// livePlan reads the external plan again and requires the content that was saved. Callers use
// it before they allocate, approve or start a change.
func (s *Server) livePlan(ctx context.Context, saved *ddi.IPAM) (*ddi.IPAM, error) {
	if saved == nil {
		return nil, errors.New("save the " + s.Provider.PlanSystem() + " plan before requesting an address")
	}
	now, err := s.Provider.ReadPlan(ctx, s.Delegated)
	if err != nil {
		return nil, err
	}
	if now.Revision != saved.Revision {
		return nil, errors.New(s.Provider.PlanSystem() + " changed since the saved plan. Read and save it again")
	}
	return &now, nil
}

// externalPlan reads the external plan. POST saves it only if the operator reviewed
// the same revision. The product itself is never changed.
func (s *Server) externalPlan(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != "operator" {
		send(w, 403, "Requires a network operator.")
		return
	}
	product := s.Provider.PlanSystem()
	if product == "" {
		send(w, 404, "No external address plan configured.")
		return
	}
	var revision string
	if r.Method == http.MethodPost && (!readInput(r.Body, fields{"Revision": &revision}) || !validRevision.MatchString(revision)) {
		send(w, 400, "Supply only the 64-character plan revision you reviewed.")
		return
	}
	plan, err := s.Provider.ReadPlan(ctx, s.Delegated)
	if err != nil {
		send(w, 409, product+" plan is unavailable. "+err.Error()+".")
		return
	}
	if r.Method == http.MethodGet {
		out := planReport{Plan: plan}
		err = s.DB.Do(ctx, false, func(t *store.Tx) error {
			var last ddi.Snapshot
			if e := t.Latest("refresh", &last); e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
			if last.IPAM != nil {
				out.Saved = last.IPAM.Revision
			}
			claims, e := t.Claims("")
			out.Changes = plan.Changes(last.Plan, claims)
			return e
		})
		if err != nil {
			send(w, 503, "Unable to complete this operation. Check the database and scope.")
			return
		}
		send(w, 200, out)
		return
	}
	if revision != plan.Revision {
		send(w, 409, product+" changed after your review. Read it again.")
		return
	}
	if len(plan.Rows) == 0 {
		send(w, 409, product+" has no complete device assignment in this prefix. An empty plan does not show that addresses are free.")
		return
	}
	var result Report
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		snap := s.Provider.Collect(ctx, plan.Plan())
		snap.IPAM = &plan
		result = report(snap)
		return t.Append(u.ID, "refresh", rand.Text(), snap)
	})
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	send(w, 200, result)
}
