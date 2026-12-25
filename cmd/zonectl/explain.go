// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// explained are the types that people ask about.
var explained = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA"}

// explain tells what a client of this site gets for a name, and why. It only
// reads.
func (s *Server) explain(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	const usage = "Supply a name, and if you like a record type (A, AAAA, CNAME, MX, TXT, SRV, PTR, NS or CAA) and the address of a client."
	values, err := url.ParseQuery(r.URL.RawQuery)
	one := func(key string) string {
		if len(values[key]) == 1 {
			return strings.TrimSpace(values[key][0])
		}
		return ""
	}
	name, typ, from := one("name"), strings.ToUpper(one("type")), one("from")
	for key, list := range values {
		if len(list) != 1 || !slices.Contains([]string{"name", "type", "from"}, key) {
			err = url.InvalidHostError(key)
		}
	}
	if ip, e := netip.ParseAddr(name); e == nil {
		name, typ = reverseName(ip.String()), "PTR"
	}
	if typ == "" {
		typ = "A"
	}
	full, nameErr := s.fullName(name)
	if from != "" {
		if _, e := netip.ParseAddr(from); e != nil {
			err = e
		}
	}
	if err != nil || nameErr != nil || !slices.Contains(explained, typ) {
		send(w, 400, usage)
		return
	}
	l := ddi.Look{Scope: s.Provider.Scope, Access: s.Provider.Access != nil, Views: []string{}}
	var wait sync.WaitGroup
	wait.Go(func() {
		st, err := s.readRecords(ctx)
		l.Rules, l.Changes = st.rules, st.changes
		if err != nil {
			l.RulesError = sentence(err.Error())
		}
	})
	wait.Go(func() { l.Resolver = s.Provider.Reply(ctx, s.Provider.Resolver, full, typ) })
	if s.ownName(full) {
		wait.Go(func() { l.Authority = s.Provider.Reply(ctx, s.Provider.Authority, full, typ) })
	}
	if s.Provider.Access != nil {
		wait.Go(func() { l.Forwards, _ = s.Provider.Access.Forwards(ctx) })
	}
	wait.Wait()
	l.Views = s.otherViews(ctx, map[string]bool{full: true})
	send(w, 200, l.Explain(full, typ, from, time.Now()))
}

func (s *Server) ownName(name string) bool {
	return strings.HasSuffix("."+name, "."+s.Provider.Scope.Zone) || strings.HasSuffix("."+name, "."+s.Provider.Scope.Reverse)
}

// fullName reads a name as people type it. A single label belongs to the
// forward zone.
func (s *Server) fullName(text string) (string, error) {
	return ddi.FullName(text, s.Provider.Scope.Zone)
}

// otherViews tells which other sites answer these names of the same zone in
// their own way. It names only sites that this person may read.
func (s *Server) otherViews(ctx context.Context, named map[string]bool) []string {
	out := []string{}
	reads, _ := ctx.Value(readsKey{}).(func(*estateSite) bool)
	for _, x := range s.tenantSites() {
		scope := x.Provider.Scope
		if x.Server == s || scope.Zone != s.Provider.Scope.Zone || scope.View == s.Provider.Scope.View || reads == nil || !reads(x) {
			continue
		}
		var last *savedEntry
		if x.DB.Do(ctx, false, func(t *store.Tx) (e error) { last, e = x.lastSaved(t); return e }) != nil || last == nil {
			out = append(out, "The view "+scope.View+" at site "+scope.Site+" serves the same zone and could not be compared.")
			continue
		}
		own := map[string]bool{}
		for _, r := range last.snap.Records {
			if name := ddi.CanonicalName(r.Name); named[name] && !own[name] {
				own[name] = true
				out = append(out, "The view "+scope.View+" at site "+scope.Site+" has its own answer for "+strings.TrimSuffix(name, ".")+". It stays as it is.")
			}
		}
	}
	return out
}
