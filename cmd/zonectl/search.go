package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

type inventoryEntry struct {
	ddi.Assignment
	Kind, Detail string
	ChangeID     string `json:",omitempty"`
	Matched      bool
}
type inventoryResults struct {
	Scope   ddi.Scope
	Sources []ddi.Source
	Checked time.Time
	Current bool
	Matches int
	Entries []inventoryEntry
}

func validSearch(q string) bool {
	return len(q) > 0 && len(q) <= 256 && utf8.ValidString(q) && strings.IndexFunc(q, unicode.IsControl) < 0
}

// Use the exact address for complete IPs. A prefix selects members even when
// it starts between two addresses. Text searches never cross scope boundaries.
func matcher(query string) func(inventoryEntry) bool {
	q := strings.ToLower(query)
	if prefix, e := netip.ParsePrefix(q); e == nil {
		return func(r inventoryEntry) bool {
			ip, e := netip.ParseAddr(r.Address)
			return e == nil && prefix.Contains(ip)
		}
	}
	if ip, e := netip.ParseAddr(q); e == nil {
		return func(r inventoryEntry) bool { return r.Address == ip.String() }
	}
	if strings.HasPrefix(q, "#") {
		return func(r inventoryEntry) bool { return slices.Contains(strings.Fields(r.Tags), q[1:]) }
	}
	if mac, e := ddi.MAC(q); e == nil {
		return func(r inventoryEntry) bool { return r.Device == mac }
	}
	return func(r inventoryEntry) bool {
		for _, v := range []string{r.Address, r.Name, r.Device, r.Owner, r.Tags, r.ChangeID} {
			if strings.Contains(strings.ToLower(v), q) {
				return true
			}
		}
		return false
	}
}

func ptrAddress(owner string) string {
	reversed, ok := strings.CutSuffix(owner, ".in-addr.arpa.")
	if !ok {
		return ""
	}
	parts := strings.Split(reversed, ".")
	slices.Reverse(parts)
	ip, err := netip.ParseAddr(strings.Join(parts, "."))
	if err != nil || !ip.Is4() {
		return ""
	}
	return ip.String()
}

// Use only direct name, MAC or address links. A relation is a reason to
// investigate, never evidence that two records belong to one device.
func inventorySearch(s ddi.Snapshot, jobs []store.Work, query string, now time.Time) inventoryResults {
	out := inventoryResults{Scope: s.Scope, Sources: s.Sources, Checked: now, Current: s.Complete(now), Entries: []inventoryEntry{}}
	matches := matcher(query)
	var all []inventoryEntry
	related := map[string]bool{}
	keys := func(a ddi.Assignment) []string {
		var out []string
		for i, k := range []string{a.Address, strings.TrimSuffix(strings.ToLower(a.Name), "."), a.Device} {
			if k != "" {
				out = append(out, fmt.Sprintf("%d/%s", i, k))
			}
		}
		return out
	}
	add := func(kind, detail, id string, a ddi.Assignment) {
		item := inventoryEntry{Assignment: a, Kind: kind, Detail: detail, ChangeID: id}
		item.Matched = matches(item)
		if item.Matched {
			out.Matches++
			for _, key := range keys(a) {
				related[key] = true
			}
		}
		all = append(all, item)
	}
	for _, a := range s.Plan {
		add("Address plan", "CSV intent", "", a)
	}
	if s.IPAM != nil {
		for _, r := range s.IPAM.Rows {
			add(s.IPAM.Source.System, strings.TrimSpace(fmt.Sprintf("ip-address/%d · %s %s", r.ID, r.Node, r.Interface)), "", r.Assignment)
		}
		for _, o := range s.IPAM.Occupied {
			detail := "Held · " + o.Object + " · " + o.Reason
			if o.First != o.Last {
				detail += " · through " + o.Last
			}
			add(s.IPAM.Source.System, detail, "", ddi.Assignment{Address: o.First, Name: o.Name, Device: o.Device})
		}
	}
	for _, w := range jobs {
		if w.Plan.Scope != s.Scope {
			continue
		}
		add("Device change", w.State+" · retire on "+w.Plan.RetireOn, w.Plan.ID, w.Plan.Claim)
	}
	for _, a := range s.Network.Reservations {
		add("Kea reservation", "Configured reservation", "", a)
	}
	for _, l := range s.Network.Leases {
		detail := fmt.Sprintf("State %d", l.State)
		if l.State == 1 {
			detail = "Declined"
		}
		if l.State == 0 {
			detail = "Expired"
			if l.End > now.Unix() {
				detail = "Active at last observation"
			}
		}
		add("Kea lease", detail+" · ends "+time.Unix(l.End, 0).UTC().Format(time.RFC3339), "", ddi.Assignment{Address: l.Address, Device: l.Device})
	}
	for _, r := range s.Records {
		detail := fmt.Sprintf("%s · TTL %d", r.Type, r.TTL)
		if r.Type != "A" && r.Type != "AAAA" && r.Type != "PTR" {
			add(s.ZoneSource(), detail, "", ddi.Assignment{Name: r.Name})
			continue
		}
		for group, values := range [][]string{r.Values, r.Disabled} {
			for _, v := range values {
				a := ddi.Assignment{Address: v, Name: r.Name}
				d := detail
				if r.Type == "PTR" {
					a.Address = ptrAddress(r.Name)
					a.Name = v
					d += " · " + r.Name
				}
				if group == 1 {
					d += " · disabled"
				}
				add(s.ZoneSource(), d, "", a)
			}
		}
	}
	for _, f := range s.Findings(now) {
		if f.Name != "" || f.Address != "" {
			add("Finding", f.Source+" · "+f.Problem+" "+f.Action, "", ddi.Assignment{Name: f.Name, Address: f.Address})
		}
	}
	for _, e := range all {
		if e.Matched || slices.ContainsFunc(keys(e.Assignment), func(k string) bool { return related[k] }) {
			out.Entries = append(out.Entries, e)
		}
	}
	return out
}

func (s *Server) search(ctx context.Context, q string) (inventoryResults, error) {
	var out inventoryResults
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		snap := ddi.Snapshot{Scope: s.Provider.Scope}
		if err := t.Latest("refresh", &snap); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if snap.Scope != s.Provider.Scope {
			return errors.New("unexpected observation scope")
		}
		jobs, err := t.List()
		if err != nil {
			return err
		}
		out = inventorySearch(snap, jobs, q, time.Now())
		return nil
	})
	return out, err
}
