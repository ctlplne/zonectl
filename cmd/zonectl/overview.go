package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// Cross-site reads use saved data only and never contact a provider. They run
// outside the per-site slots, so they still answer while a site is stalled.
const (
	overviewReads   = 4
	overviewTimeout = 5 * time.Second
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
	Next      string

	complete     bool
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

func (s *Server) summary(ctx context.Context, e siteEntry, now time.Time) siteSummary {
	out := siteSummary{siteEntry: e, Changes: map[string]int{}, Attention: []ddi.Attention{}}
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		var snap ddi.Snapshot
		if err := t.Latest("refresh", &snap); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		jobs, err := t.List()
		if err != nil {
			return err
		}
		for _, j := range jobs {
			out.Changes[j.State]++
			if a, ok := j.Plan.Next(j.State, now); ok {
				out.Attention = append(out.Attention, a)
			}
		}
		ddi.SortAttention(out.Attention)
		if out.Frozen, err = blocked(t, now); err != nil {
			return err
		}
		if len(snap.Sources) == 0 {
			out.Next = "Save an address plan for this site."
			return nil
		}
		saved := snap.Sources[0].Observed
		out.Saved = &saved
		out.Current = snap.Complete(now)
		out.Devices = len(snap.Plan)
		out.complete = snap.Complete(saved)
		out.pool, out.leased = snap.Network.PoolUse(saved)
		if snap.IPAM != nil {
			out.Held = len(snap.IPAM.Occupied)
		}
		// Judge findings at the time of the observation. Age is shown separately.
		out.Findings = len(snap.Findings(saved))
		switch {
		case !snap.Complete(saved):
			out.Next = "The last read was incomplete. Check the sources and save again."
		case len(out.Attention) > 0:
			out.Next = "Work through the waiting changes."
		case out.Findings > 0:
			out.Next = "Review the findings."
		default:
			out.Next = "Nothing is waiting."
		}
		return nil
	})
	if err != nil {
		return siteSummary{siteEntry: e, Problem: unreadable, Changes: map[string]int{}, Attention: []ddi.Attention{}, Next: "Check the database, then reload."}
	}
	return out
}

func (s *Server) matches(ctx context.Context, e siteEntry, q string) siteMatches {
	found, err := s.search(ctx, q)
	if err != nil {
		return siteMatches{siteEntry: e, Problem: unreadable, Entries: []inventoryEntry{}}
	}
	out := siteMatches{siteEntry: e, Current: found.Current, Matches: found.Matches, Entries: found.Entries}
	if len(out.Entries) > maxSiteEntries {
		out.Entries, out.Truncated = out.Entries[:maxSiteEntries], true
	}
	return out
}

// across runs one read for each authorized site and keeps their order.
func across[T any](ctx context.Context, e *Estate, sites []*estateSite, read func(context.Context, *estateSite) T) []T {
	out := make([]T, len(sites))
	var wait sync.WaitGroup
	for i, s := range sites {
		wait.Go(func() {
			e.reads <- struct{}{}
			defer func() { <-e.reads }()
			ctx, cancel := context.WithTimeout(ctx, overviewTimeout)
			defer cancel()
			out[i] = read(ctx, s)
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
		send(w, 200, across(r.Context(), e, allowed, func(ctx context.Context, s *estateSite) siteSummary {
			return s.summary(ctx, entries[s.id], now)
		}))
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	q := strings.TrimSpace(values.Get("q"))
	if err != nil || len(values) != 1 || len(values["q"]) != 1 || !validSearch(q) {
		send(w, 400, "Supply one inventory search term of 1 to 256 bytes.")
		return
	}
	send(w, 200, across(r.Context(), e, allowed, func(ctx context.Context, s *estateSite) siteMatches {
		return s.matches(ctx, entries[s.id], q)
	}))
}
