package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

func (s *Server) observe(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if u.Role != "observer" {
		send(w, 403, "Only a designated client observer may attest acquisition and renewal.")
		return
	}
	var report ddi.ClientReport
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&report) != nil || !validID.MatchString(report.ID) {
		send(w, 400, "Invalid client report.")
		return
	}
	var job store.Work
	var issue string
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		var e error
		job, e = t.Work(report.ID)
		if e != nil || job.Revision != report.Revision || ddi.Fingerprint(job.Plan) != job.Revision {
			return errors.New("unknown revision")
		}
		if e = t.RequireClaim(job.Plan); e != nil {
			return e
		}
		if job.State == "verified" {
			return nil
		}
		if job.State != "awaiting-observation" {
			return errors.New("change is not ready for verification")
		}
		snap := s.Provider.Collect(ctx, []ddi.Assignment{job.Plan.Claim})
		if e = ddi.Verify(job.Plan, report, snap, s.Provider.Resolver, time.Now()); e != nil {
			issue = e.Error()
		}
		if e = t.Append(u.ID, "observation", rand.Text(), map[string]any{"Client": report, "Readback": snap, "Issue": issue}); e != nil {
			return e
		}
		if issue != "" {
			return nil
		}
		return t.Transition(&job, u.ID, "verified")
	})
	if err != nil {
		send(w, 409, "Check the request ID, revision and current state.")
		return
	}
	if issue != "" {
		send(w, 409, issue)
		return
	}
	send(w, 200, job)
}
