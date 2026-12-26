// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// Cross-site reads use saved data only and never contact a provider. They run
// outside the per-site slots, so they still answer while a site is stalled.
const (
	overviewReads   = 16
	overviewTimeout = 5 * time.Second
	overviewBudget  = 20 * time.Second
	maxSiteEntries  = 200
)

// siteSummary always lists the site. Problem explains any missing data.
type siteSummary struct {
	siteEntry
	Problem   string
	Saved     *time.Time
	Current   bool
	Devices   int
	Held      int
	Findings  int
	Changes   map[string]int
	Attention []ddi.Attention
	Frozen    string
	Worker    string // empty, connected or absent
	Next      string

	complete     bool
	alerts       []string
	watch        []string
	watched      int64
	pool, leased int
}
type siteMatches struct {
	siteEntry
	Problem   string
	Current   bool
	Matches   int
	Truncated bool
	Entries   []inventoryEntry
}

func entry(s *estateSite, u User) siteEntry {
	c := s.Provider.Scope
	return siteEntry{s.id, c.Tenant, c.Site, c.Domain, c.View, c.Prefix, c.Zone, u.ID, u.Role}
}

const unreadable = "This site could not be read. Its data is missing here."

func (s *Server) summary(ctx context.Context, e siteEntry, now time.Time, head *store.Head) siteSummary {
	last, work, ok := s.current(head)
	frozenBy, held := "", false
	var alerts []ddi.DomainAlert
	var found []ddi.SiteAlert
	if ok {
		alerts, found, held = head.Alerts, head.Watched, head.Worker
		if f := ddi.Active(head.Freezes, now); f != nil {
			frozenBy = frozen(f)
		}
	} else if err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var err error
		if last, err = s.lastSaved(t); err != nil {
			return err
		}
		if work, err = s.work(t); err != nil {
			return err
		}
		if alerts, err = t.DomainAlerts(); err != nil {
			return err
		}
		if found, err = t.SiteAlerts(); err != nil {
			return err
		}
		if s.Remote {
			if held, err = t.Worker(); err != nil {
				return err
			}
		}
		frozenBy, err = blocked(t, now)
		return err
	}); err != nil {
		return siteSummary{siteEntry: e, Problem: unreadable, Changes: map[string]int{}, Attention: []ddi.Attention{}, Next: "Check the database, then reload."}
	}
	out := siteSummary{siteEntry: e, Changes: work.states, Attention: []ddi.Attention{}, Frozen: frozenBy}
	if s.Remote {
		out.Worker = "absent"
		if held {
			out.Worker = "connected"
		}
	}
	for _, j := range work.jobs {
		if a, ok := j.Plan.Next(j.State, now); ok {
			out.Attention = append(out.Attention, a)
		}
	}
	for _, a := range alerts {
		if a.State != "open" {
			continue
		}
		out.alerts = append(out.alerts, a.Level)
		if a.Level != "notice" {
			out.Attention = append(out.Attention, ddi.Attention{ID: a.ID, Name: a.Domain, Owner: a.Owner, State: ddi.DomainState, Role: "operator", Action: a.Problem + " " + a.Action})
		}
	}
	for _, a := range found {
		if a.State != "open" {
			continue
		}
		out.watch = append(out.watch, a.Level)
		// A device near its retirement date is already in the list.
		if a.Kind != "due" {
			out.Attention = append(out.Attention, ddi.Attention{ID: a.ID, Name: a.Name, Address: a.Address, State: ddi.AlertState, Role: "operator", Action: a.Problem + " " + a.Action})
		}
	}
	records, err := s.recordsAt(ctx, head)
	if err != nil {
		return siteSummary{siteEntry: e, Problem: unreadable, Changes: map[string]int{}, Attention: []ddi.Attention{}, Next: "Check the database, then reload."}
	}
	for _, c := range records.open {
		if a, ok := c.Next(now); ok {
			out.Attention = append(out.Attention, a)
		}
	}
	for _, c := range records.keys {
		if a, ok := c.Waits(now); ok {
			out.Attention = append(out.Attention, a)
		}
	}
	if s.Networks != "" && (e.Role == "operator" || e.Role == "approver") {
		st, err := s.readNetworks(ctx)
		if err != nil {
			return siteSummary{siteEntry: e, Problem: "The network plan could not be read.", Changes: map[string]int{}, Attention: []ddi.Attention{}, Next: "Check the database, then reload."}
		}
		for _, c := range st.changes {
			if c.State == "proposed" {
				a := ddi.Attention{ID: c.ID, Name: "Network plan", Owner: c.Requester, State: ddi.NetworkState, Role: "approver", Action: "Decide about this request. " + strings.Join(c.Summary[:min(len(c.Summary), 3)], ". ") + "."}
				if !c.Current(st.plan) {
					a.Role, a.Action = "requester", "The network plan changed after this request was made. Withdraw it and ask again."
				}
				out.Attention = append(out.Attention, a)
			}
		}
	}
	if s.watched != nil {
		out.watched = s.watched.Load()
	}
	ddi.SortAttention(out.Attention)
	if last == nil || len(last.snap.Sources) == 0 {
		out.Next = "Save an address plan for this site."
		return out
	}
	snap := last.snap
	saved := snap.Sources[0].Observed
	out.Saved = &saved
	out.Current = snap.Complete(now)
	out.Devices = s.known(last, work)
	out.complete, out.Findings, out.pool, out.leased = last.complete, last.findings, last.pool, last.leased
	if snap.IPAM != nil {
		out.Held = len(snap.IPAM.Occupied)
	}
	switch {
	case out.Worker == "absent":
		out.Next = "The worker of this site is not connected. Saved data stays readable. Live checks and changes wait for it."
	case !last.complete:
		out.Next = "The last read was incomplete. Check the sources and save again."
	case len(out.Attention) > 0:
		out.Next = "Work through the waiting changes."
	case out.Findings > 0:
		out.Next = "Review the findings."
	default:
		out.Next = "Nothing is waiting."
	}
	return out
}

func (s *Server) matches(ctx context.Context, e siteEntry, q string, head *store.Head) siteMatches {
	var found inventoryResults
	if last, work, ok := s.current(head); ok {
		found = s.searchIn(last, work, q)
	} else {
		var err error
		if found, err = s.search(ctx, q); err != nil {
			return siteMatches{siteEntry: e, Problem: unreadable, Entries: []inventoryEntry{}}
		}
	}
	out := siteMatches{siteEntry: e, Current: found.Current, Matches: found.Matches, Entries: found.Entries}
	if len(out.Entries) > maxSiteEntries {
		out.Entries, out.Truncated = out.Entries[:maxSiteEntries], true
	}
	return out
}

// across runs one read for each authorized site and keeps their order.
func across[T any](ctx context.Context, e *Estate, sites []*estateSite, read func(context.Context, *estateSite, *store.Head) T) []T {
	out := make([]T, len(sites))
	var wait sync.WaitGroup
	// One budget covers waiting and reading. A site that gets no turn in time is
	// reported as unreadable, because its read starts with an expired context.
	ctx, cancel := context.WithTimeout(ctx, overviewBudget)
	defer cancel()
	// Ask once which sites changed. If that fails, each site is read on its own.
	dbs := make([]store.DB, len(sites))
	for i, s := range sites {
		dbs[i] = s.DB
	}
	short, stop := context.WithTimeout(ctx, overviewTimeout)
	heads, err := store.Heads(short, dbs)
	stop()
	for i, s := range sites {
		var head *store.Head
		if err == nil {
			head = &heads[i]
		}
		if _, _, ok := s.current(head); ok {
			// Only this computer's time is needed. Share it with other requests.
			wait.Go(func() {
				e.compute <- struct{}{}
				defer func() { <-e.compute }()
				out[i] = read(ctx, s, head)
			})
			continue
		}
		wait.Go(func() {
			select {
			case e.reads <- struct{}{}:
				defer func() { <-e.reads }()
			case <-ctx.Done():
			}
			one, cancel := context.WithTimeout(ctx, overviewTimeout)
			defer cancel()
			out[i] = read(one, s, nil)
		})
	}
	wait.Wait()
	return out
}

func (e *Estate) crossSite(w http.ResponseWriter, r *http.Request, allowed []*estateSite, list []siteEntry) {
	entries := map[string]siteEntry{}
	for _, x := range list {
		entries[x.ID] = x
	}
	if r.URL.Path == "/v1/overview" {
		now := time.Now()
		send(w, 200, across(r.Context(), e, allowed, func(ctx context.Context, s *estateSite, h *store.Head) siteSummary {
			return s.summary(ctx, entries[s.id], now, h)
		}))
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	q := strings.TrimSpace(values.Get("q"))
	if err != nil || len(values) != 1 || len(values["q"]) != 1 || !validSearch(q) {
		send(w, 400, "Supply one inventory search term of 1 to 256 bytes.")
		return
	}
	send(w, 200, across(r.Context(), e, allowed, func(ctx context.Context, s *estateSite, h *store.Head) siteMatches {
		return s.matches(ctx, entries[s.id], q, h)
	}))
}
