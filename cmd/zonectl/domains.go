// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

const (
	domainEvery = 6 * time.Hour
	domainTick  = 10 * time.Minute
)

// domainState is everything stored about the domains of one site.
type domainState struct {
	register []ddi.Registration
	checked  *time.Time
	checks   []ddi.DomainCheck
	alerts   []ddi.DomainAlert
}

// domainRun is one stored check of all watched domains.
type domainRun struct {
	Checked time.Time
	Checks  []ddi.DomainCheck
}

type domainRow struct {
	Name         string
	Registration *ddi.Registration
	Check        *ddi.DomainCheck
}
type domainAlert struct {
	ddi.DomainAlert
	Confirmed bool // the last check shows it as well
}
type domainReport struct {
	Checked *time.Time
	Stale   bool
	Domains []domainRow
	Alerts  []domainAlert
	Next    string
}

func (s *Server) readDomains(t *store.Tx) (domainState, error) {
	var out domainState
	var run domainRun
	if err := t.Latest("domains", &out.register); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	if err := t.Latest("domain-check", &run); err == nil {
		out.checked = &run.Checked
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	// A domain that is no longer watched has no current evidence.
	for _, c := range run.Checks {
		for i := range c.Servers {
			// A check that an earlier release stored has no such lists.
			v := &c.Servers[i]
			for _, list := range []*[]string{&v.Published, &v.Signing, &v.Data, &v.Wanted} {
				if *list == nil {
					*list = []string{}
				}
			}
		}
		for _, w := range s.Domains {
			if w.Name == c.Name {
				out.checks = append(out.checks, c)
			}
		}
	}
	var err error
	out.alerts, err = t.DomainAlerts()
	return out, err
}

// raise stores every alert that opens, changes or ends, with the event that
// caused it.
func raise(t *store.Tx, st *domainState, now time.Time) error {
	for _, a := range ddi.AlertChanges(st.alerts, st.register, st.checks, now) {
		if err := t.Append("system", "domain-alert", rand.Text(), a); err != nil {
			return err
		}
	}
	var err error
	st.alerts, err = t.DomainAlerts()
	return err
}

func (s *Server) domainReport(st domainState, now time.Time) domainReport {
	out := domainReport{Checked: st.checked, Domains: []domainRow{}, Alerts: []domainAlert{}}
	out.Stale = len(s.Domains) > 0 && (st.checked == nil || now.Sub(*st.checked) > 2*domainEvery)
	row := func(name string) *domainRow {
		i := slices.IndexFunc(out.Domains, func(r domainRow) bool { return r.Name == name })
		if i < 0 {
			out.Domains = append(out.Domains, domainRow{Name: name})
			i = len(out.Domains) - 1
		}
		return &out.Domains[i]
	}
	for i, d := range st.register {
		row(d.Name).Registration = &st.register[i]
	}
	for _, w := range s.Domains {
		row(w.Name)
	}
	for i, c := range st.checks {
		row(c.Name).Check = &st.checks[i]
	}
	slices.SortFunc(out.Domains, func(a, b domainRow) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	current := map[string]ddi.DomainAlert{}
	for _, r := range out.Domains {
		for _, a := range ddi.ProblemsWith(r.Registration, r.Check, now) {
			current[a.ID] = a
		}
	}
	open := 0
	for _, a := range st.alerts {
		x := domainAlert{DomainAlert: a}
		if live, ok := current[a.ID]; ok && a.State == "open" {
			// Show today's wording, such as the days that are left.
			x.Level, x.Problem, x.Action, x.Confirmed = live.Level, live.Problem, live.Action, true
		}
		if a.State == "open" {
			open++
		} else if a.Fixed == nil || now.Sub(*a.Fixed) > 90*24*time.Hour {
			continue
		}
		out.Alerts = append(out.Alerts, x)
	}
	switch {
	case len(out.Domains) == 0:
		out.Next = "Save a domain register, or configure the domains to watch."
	case out.Stale:
		out.Next = "The last delegation check is missing or old. Run one now."
	case open > 0:
		out.Next = "Work through the open problems. zonectl changes nothing at a registrar or parent."
	case len(s.Domains) == 0:
		out.Next = "Only expiry dates are tracked. Configure parent and domain servers to check delegation."
	default:
		out.Next = "Nothing is waiting."
	}
	return out
}

// checkDomains asks the configured servers before it opens a transaction, so a
// slow server never holds the site lock.
func (s *Server) checkDomains(ctx context.Context, actor string) (domainReport, error) {
	run := domainRun{time.Now().UTC(), s.Provider.CheckDomains(ctx, s.Domains)}
	var st domainState
	err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		var e error
		if st, e = s.readDomains(t); e != nil {
			return e
		}
		// A slower check that started earlier must not replace a newer one.
		if st.checked != nil && st.checked.After(run.Checked) {
			return nil
		}
		if e = t.Append(actor, "domain-check", rand.Text(), run); e != nil {
			return e
		}
		st.checked, st.checks = &run.Checked, run.Checks
		return raise(t, &st, time.Now())
	})
	return s.domainReport(st, time.Now()), err
}

func (s *Server) domains(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	if r.Method != http.MethodGet && u.Role != "operator" {
		send(w, 403, "Requires a network operator.")
		return
	}
	var out domainReport
	var err error
	switch r.URL.Path {
	case "/v1/delegation":
		var confirm string
		if !readInput(r.Body, fields{"Check": &confirm}) || confirm != "now" {
			send(w, 400, `Send {"Check":"now"} to check every watched domain.`)
			return
		}
		out, err = s.checkDomains(ctx, u.ID)
	case "/v1/register":
		list, e := ddi.Registrations(r.Body)
		if e != nil {
			send(w, 400, e.Error())
			return
		}
		err = s.DB.Do(ctx, true, func(t *store.Tx) error {
			st, e := s.readDomains(t)
			if e != nil {
				return e
			}
			if e = t.Append(u.ID, "domains", rand.Text(), list); e != nil {
				return e
			}
			st.register = list
			if e = raise(t, &st, time.Now()); e != nil {
				return e
			}
			out = s.domainReport(st, time.Now())
			return nil
		})
	default:
		err = s.DB.Do(ctx, false, func(t *store.Tx) error {
			st, e := s.readDomains(t)
			out = s.domainReport(st, time.Now())
			return e
		})
	}
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	send(w, 200, out)
}

// domainWatch repeats the check and the expiry reminders. It keeps no state, so
// a restart neither repeats an alert nor skips one.
func (s *Server) domainWatch(ctx context.Context, slot chan struct{}, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case slot <- struct{}{}:
			if err := s.domainsDue(ctx, time.Now()); err != nil {
				slog.Warn("domain checks waiting", "site", s.Provider.Scope.Site, "problem", err.Error())
			}
			<-slot
		default: // The site is busy. Look again at the next tick.
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) domainsDue(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	due := false
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		st, e := s.readDomains(t)
		due = (len(s.Domains) > 0 || len(st.register) > 0) && (st.checked == nil || now.Sub(*st.checked) >= domainEvery)
		return e
	})
	if err == nil && due {
		_, err = s.checkDomains(ctx, "system")
	}
	if err != nil {
		return errors.New("history or database unavailable")
	}
	return nil
}
