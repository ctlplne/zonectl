// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"maps"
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

// explained are the types that people ask about. DHCP asks about a device.
var explained = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "PTR", "NS", "CAA", ddi.DHCPType}

// explain tells what a client of this site gets for a name, and why, or which
// address and options a device gets. It only reads.
func (s *Server) explain(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	const usage = "Supply a name, and if you like a record type (A, AAAA, CNAME, MX, TXT, SRV, PTR, NS or CAA) and the address of a client. For a device, supply its identifier, or its address or name with the type DHCP."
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
	_, noDevice := s.Provider.Scope.Identifier(name)
	if err == nil && name != "" && from == "" && (typ == ddi.DHCPType || typ == "" && noDevice == nil && strings.Contains(name, ":")) {
		s.explainDevice(ctx, w, name)
		return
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
	if err != nil || nameErr != nil || !slices.Contains(explained, typ) || typ == ddi.DHCPType {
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
	servers := s.Provider.Servers(s.Provider.ZoneOf(full))
	wait.Go(func() {
		at := s.Provider.Resolver
		if last := servers[len(servers)-1]; last.Role == "resolver" {
			at = last.Address
		}
		l.Resolver = s.Provider.Reply(ctx, at, full, typ)
	})
	if s.ownName(full) {
		wait.Go(func() { l.Authority = s.Provider.Reply(ctx, servers[0].Address, full, typ) })
	}
	wait.Wait()
	l.Plan, l.Saved = s.savedPlan(ctx)
	l.Views = s.otherViews(ctx, map[string]bool{full: true})
	send(w, 200, l.Explain(full, typ, from, time.Now()))
}

// savedPlan returns the address plan of the last saved comparison. Without one, an
// explanation says nothing about it.
func (s *Server) savedPlan(ctx context.Context) (plan []ddi.Assignment, at time.Time) {
	s.DB.Do(ctx, false, func(t *store.Tx) error {
		last, err := s.lastSaved(t)
		if last != nil {
			plan, at = last.snap.Plan, last.snap.Read()
		}
		return err
	})
	return plan, at
}

// explainDevice tells which address, times and options a device gets, and why.
func (s *Server) explainDevice(ctx context.Context, w http.ResponseWriter, asked string) {
	l := ddi.DeviceLook{Scope: s.Provider.Scope}
	var wait sync.WaitGroup
	var given, zones error
	wait.Go(func() { l.Given, given = s.Provider.Given(ctx) })
	wait.Go(func() { l.Records, zones = s.Provider.RecordZones(ctx) })
	var further []ddi.Record
	var silent map[string]string
	wait.Go(func() { further, silent = s.Provider.MoreRecords(ctx) })
	wait.Wait()
	l.Records = append(l.Records, further...)
	if given != nil {
		send(w, 503, "The DHCP server cannot be read. "+sentence(given.Error()))
		return
	}
	if zones != nil {
		l.Unread = sentence(zones.Error())
	} else if len(silent) > 0 {
		l.Partly = strings.Join(slices.Sorted(maps.Keys(silent)), ", ")
	}
	device, _, err := l.Find(asked)
	if err != nil {
		send(w, 404, sentence(err.Error()))
		return
	}
	err = s.DB.Do(ctx, false, func(t *store.Tx) error {
		work, e := s.work(t)
		if e != nil {
			return e
		}
		for _, j := range work.jobs {
			if device != "" && j.Plan.Claim.Device == device && (ddi.Managed{Plan: j.Plan, State: j.State}).Open() {
				full, e := t.Work(j.Plan.ID)
				if e != nil {
					return e
				}
				l.Job = &full.Plan
			}
		}
		l.Changes, e = t.RecordChanges()
		return e
	})
	if err != nil {
		send(w, 503, "The history cannot be read. Check the database.")
		return
	}
	l.Plan, l.Saved = s.savedPlan(ctx)
	out, err := l.Explain(asked, time.Now())
	if err != nil {
		send(w, 404, sentence(err.Error()))
		return
	}
	send(w, 200, out)
}

// forget takes a name and everything below it out of the cache of the resolver,
// so that clients get the present answer at once. No record changes.
func (s *Server) forget(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	var name string
	if u.Role != "operator" {
		send(w, 403, "Only an operator can clear a name from the cache.")
		return
	}
	if !readInput(r.Body, fields{"Name": &name}) {
		send(w, 400, "Supply only a Name.")
		return
	}
	full, err := s.fullName(name)
	if err != nil {
		send(w, 400, sentence(err.Error()))
		return
	}
	if _, err = s.Provider.Writer(s.Execution); err != nil || s.Provider.Access == nil {
		send(w, 409, "zonectl may not use the interface of this site's resolver. Clear the name there.")
		return
	}
	n, err := s.Provider.Access.Forget(ctx, full)
	if err != nil {
		send(w, 503, "The resolver did not clear the name. "+sentence(err.Error()))
		return
	}
	if s.DB.Do(ctx, true, func(t *store.Tx) error {
		return t.Append(u.ID, "cache-cleared", rand.Text(), map[string]any{"Name": full, "Entries": n})
	}) != nil {
		send(w, 503, "The resolver cleared the name, but that could not be stored in the history.")
		return
	}
	send(w, 200, map[string]any{"Name": full, "Entries": n, "Next": "The resolver forgot this name and everything below it. Devices can still keep an older answer until its lifetime ends."})
}

func (s *Server) ownName(name string) bool {
	return s.Provider.ZoneOf(name) != ""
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
