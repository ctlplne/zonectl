// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type bulkReport struct {
	Batch, Revision string
	Rows            []ddi.BulkRow
	Counts          map[string]int
	Next            string
}

var validBatch = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,70}$`)

// bulkTime leaves room to answer before the request itself times out.
const bulkTime = 30 * time.Second

// batch reads every stored change of a batch.
func batch(t *store.Tx, id string) ([]store.Work, error) {
	var out []store.Work
	for n := range ddi.MaxBulk {
		w, err := t.Work(ddi.BulkID(id, n))
		if errors.Is(err, pgx.ErrNoRows) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

func bulkOf(id string, list []store.Work, problems map[string]string) bulkReport {
	out := bulkReport{Batch: id, Rows: []ddi.BulkRow{}, Counts: map[string]int{}}
	for _, w := range list {
		a := w.Plan.Claim
		out.Rows = append(out.Rows, ddi.BulkRow{ID: w.Plan.ID, Name: a.Name, Device: a.Device, Address: a.Address, State: w.State, Revision: w.Revision, Problem: problems[w.Plan.ID]})
		out.Counts[w.State]++
	}
	out.Revision = ddi.BulkRevision(out.Rows)
	switch {
	case out.Counts["proposed"] > 0:
		out.Next = "Another person approves exactly this batch."
	case out.Counts["approved"] > 0 || len(problems) > 0:
		out.Next = "An operator applies the batch. Repeat this until no device is left."
	case out.Counts["awaiting-observation"] > 0:
		out.Next = "Each device is published and waits for its own client check."
	default:
		out.Next = "Nothing is waiting in this batch."
	}
	return out
}

func (s *Server) bulk(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	var action, id, text, revision string
	if !readInput(r.Body, fields{"Action": &action, "Batch": &id, "Rows": &text, "Revision": &revision}) || !validBatch.MatchString(id) {
		send(w, 400, "Supply Action, Batch, Rows and Revision. A batch name uses 8 to 70 letters, digits, hyphens or underscores.")
		return
	}
	role := map[string]string{"preview": "requester", "submit": "requester", "approve": "approver", "apply": "operator", "read": u.Role}[action]
	if role == "" {
		send(w, 400, "Action is preview, submit, approve, apply or read.")
		return
	}
	if u.Role != role {
		send(w, 403, "Your role cannot do this.")
		return
	}
	var out bulkReport
	var problem string
	var err error
	switch action {
	case "preview", "submit":
		list, e := ddi.BulkRequests(text)
		if e != nil {
			send(w, 400, e.Error())
			return
		}
		out, problem, err = s.requestAll(ctx, id, list, action == "submit", u)
	case "approve":
		out, problem, err = s.approveAll(ctx, id, revision, u)
	case "apply":
		out, problem, err = s.applyAll(ctx, id, revision, u)
	default:
		err = s.DB.Do(ctx, false, func(t *store.Tx) error {
			list, e := batch(t, id)
			if len(list) == 0 {
				problem = "No such batch."
			}
			out = bulkOf(id, list, nil)
			return e
		})
	}
	if err != nil {
		send(w, 503, "Unable to complete this operation. Nothing of this step was stored unless the batch shows it.")
		return
	}
	if problem != "" {
		send(w, 409, problem)
		return
	}
	send(w, 200, out)
}

// requestAll claims every device or none.
func (s *Server) requestAll(ctx context.Context, id string, list []ddi.Request, submit bool, u User) (out bulkReport, problem string, err error) {
	err = s.DB.Do(ctx, submit, func(t *store.Tx) error {
		known, e := batch(t, id)
		if e != nil {
			return e
		}
		if len(known) > 0 {
			// A repeated submission of the same devices is the same batch.
			equal := len(known) == len(list)
			for i := range list {
				if !equal {
					break
				}
				want := list[i]
				want.Name, _ = ddi.Host(want.Name)
				want.Device, _ = s.Provider.Scope.Identifier(want.Device)
				equal = want == original(known[i].Plan) && same(known[i].Plan.Requester, u.ID)
			}
			if !equal {
				problem = "This batch name was used for other devices."
				return nil
			}
			out = bulkOf(id, known, nil)
			return nil
		}
		snap, claims, e := s.planInputs(ctx, t, "", true)
		if e != nil {
			problem = e.Error()
			return nil
		}
		plans, rows, ok := ddi.ProposeAll(snap, s.Delegated, claims, list, u.ID, id, time.Now())
		out = bulkReport{Batch: id, Rows: rows, Counts: map[string]int{}, Next: "Nothing is claimed yet. Submit the batch to claim these addresses. They can change until then."}
		if !ok {
			out.Next = "Nothing is claimed. Correct the devices with a problem and preview the batch again."
			if submit {
				problem = "Nothing was claimed, because some devices have a problem. Preview the batch to see them."
			}
			return nil
		}
		if !submit {
			return nil
		}
		var stored []store.Work
		for _, p := range plans {
			w, e := t.Propose(p)
			if held := (store.Held{}); errors.As(e, &held) {
				problem = "Nothing was claimed. " + strings.TrimSuffix(p.Claim.Name, ".") + ": " + held.Error() + "."
				return errStop
			}
			if e != nil {
				return e
			}
			stored = append(stored, w)
		}
		out = bulkOf(id, stored, nil)
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	return out, problem, err
}

// approveAll approves exactly the listed revisions or none.
func (s *Server) approveAll(ctx context.Context, id, revision string, u User) (out bulkReport, problem string, err error) {
	err = s.DB.Do(ctx, true, func(t *store.Tx) error {
		list, e := batch(t, id)
		if e != nil {
			return e
		}
		if len(list) == 0 || bulkOf(id, list, nil).Revision != revision {
			problem = "Read the batch again. Only its exact revision can be approved."
			return nil
		}
		snap, claims, e := s.planInputs(ctx, t, "", true)
		if e != nil {
			problem = e.Error()
			return nil
		}
		for i := range list {
			p := list[i].Plan
			switch {
			case same(p.Requester, u.ID):
				problem = "Another person must approve this batch."
				return nil
			case list[i].State != "proposed":
				continue
			}
			other := []ddi.Assignment{}
			for _, c := range claims {
				if c.Address != p.Claim.Address || c.Device != p.Claim.Device {
					other = append(other, c)
				}
			}
			if e := t.RequireClaim(p); e != nil {
				return e
			}
			if ddi.Fingerprint(p) != list[i].Revision || p.Revalidate(snap, s.Delegated, other, time.Now()) != nil {
				problem = "The prerequisites of " + p.Claim.Name + " changed. Nothing was approved. Cancel that request, or restore what changed."
				return errStop
			}
			if e := t.Transition(&list[i], u.ID, "approved"); e != nil {
				return e
			}
		}
		out = bulkOf(id, list, nil)
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	return out, problem, err
}

// errStop undoes a transaction whose problem was already explained.
var errStop = errors.New("stopped")

// applyAll advances one device after another. A device with a problem does not
// stop the others, but three in a row do, because then a service is down.
func (s *Server) applyAll(ctx context.Context, id, revision string, u User) (bulkReport, string, error) {
	if _, e := s.Provider.Writer(s.Execution); e != nil {
		return bulkReport{}, "Requires an operator and exclusive execution grant.", nil
	}
	read := func() (list []store.Work, err error) {
		err = s.DB.Do(ctx, false, func(t *store.Tx) (e error) { list, e = batch(t, id); return e })
		return list, err
	}
	list, err := read()
	if err != nil {
		return bulkReport{}, "", err
	}
	if len(list) == 0 || bulkOf(id, list, nil).Revision != revision {
		return bulkReport{}, "Read the batch again. Only its exact revision can be applied.", nil
	}
	problems := map[string]string{}
	end := time.Now().Add(bulkTime)
	failed := 0
	for _, w := range list {
		switch w.State {
		case "approved", "reserving", "persisting", "publishing-A", "publishing-PTR":
		default:
			continue
		}
		if failed == 3 || time.Now().After(end) {
			break
		}
		_, code, reason := s.execute(ctx, w.Plan.ID, w.Revision, u.ID)
		if code != 200 {
			problems[w.Plan.ID] = reason
			failed++
			continue
		}
		failed = 0
	}
	if list, err = read(); err != nil {
		return bulkReport{}, "", err
	}
	return bulkOf(id, list, problems), "", nil
}
