package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	if digits, ok := strings.CutSuffix(owner, ".ip6.arpa."); ok {
		parts := strings.Split(digits, ".")
		slices.Reverse(parts)
		text := strings.Join(parts, "")
		if raw, err := hex.DecodeString(text); err == nil && len(raw) == 16 && len(parts) == 32 {
			ip, _ := netip.AddrFromSlice(raw)
			return ip.String()
		}
		return ""
	}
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
	return matchEntries(s, inventoryEntries(s, jobs, now), query, now)
}

func entryKeys(a ddi.Assignment) [3]string {
	return [3]string{a.Address, strings.TrimSuffix(strings.ToLower(a.Name), "."), a.Device}
}

// matchEntries never changes the entries, which several requests may share.
func matchEntries(s ddi.Snapshot, all []inventoryEntry, query string, now time.Time) inventoryResults {
	out := inventoryResults{Scope: s.Scope, Sources: s.Sources, Checked: now, Current: s.Complete(now), Entries: []inventoryEntry{}}
	matches := matcher(query)
	var direct []int
	var related [3]map[string]bool
	for n := range related {
		related[n] = map[string]bool{}
	}
	for i := range all {
		if matches(all[i]) {
			direct = append(direct, i)
			for n, k := range entryKeys(all[i].Assignment) {
				if k != "" {
					related[n][k] = true
				}
			}
		}
	}
	out.Matches = len(direct)
	if len(direct) == 0 {
		return out
	}
	for i, e := range all {
		if len(direct) > 0 && direct[0] == i {
			direct = direct[1:]
			e.Matched = true
			out.Entries = append(out.Entries, e)
			continue
		}
		for n, k := range entryKeys(e.Assignment) {
			if k != "" && related[n][k] {
				out.Entries = append(out.Entries, e)
				break
			}
		}
	}
	return out
}

// inventoryEntries lists every searchable fact of one site.
func inventoryEntries(s ddi.Snapshot, jobs []store.Work, now time.Time) []inventoryEntry {
	var all []inventoryEntry
	add := func(kind, detail, id string, a ddi.Assignment) {
		all = append(all, inventoryEntry{Assignment: a, Kind: kind, Detail: detail, ChangeID: id})
	}
	for _, a := range s.Plan {
		add("Address plan", "CSV intent", "", a)
	}
	if s.IPAM != nil {
		for _, r := range s.IPAM.Rows {
			add(s.IPAM.Source.System, strings.Trim(r.Record()+" · "+r.Node+" "+r.Interface, " ·"), "", r.Assignment)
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
		add(s.DHCPSource()+" reservation", "Configured reservation", "", a)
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
		add(s.DHCPSource()+" lease", detail+ends(l), "", ddi.Assignment{Address: l.Address, Device: l.Device})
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
	return all
}

func (s *Server) search(ctx context.Context, q string) (inventoryResults, error) {
	var out inventoryResults
	err := s.DB.Do(ctx, false, func(t *store.Tx) error {
		last, err := s.lastSaved(t)
		if err != nil {
			return err
		}
		if last != nil && last.snap.Scope != s.Provider.Scope {
			return errors.New("unexpected observation scope")
		}
		work, err := s.work(t)
		if err != nil {
			return err
		}
		out = s.searchIn(last, work, q)
		return nil
	})
	return out, err
}

func (s *Server) searchIn(last *savedEntry, work *workEntry, q string) inventoryResults {
	snap := ddi.Snapshot{Scope: s.Provider.Scope}
	if last != nil {
		snap = *last.snap
	}
	now := time.Now()
	if s.cache == nil {
		return inventorySearch(snap, work.jobs, q, now)
	}
	seq := int64(0)
	if last != nil {
		seq = last.seq
	}
	// Lease and freshness wording depends on the time, so rebuild it often.
	e := s.cache.entries.Load()
	if e == nil || e.saved != seq || e.work != work.seq || now.Sub(e.built) > entriesAge {
		e = &entriesEntry{seq, work.seq, now, inventoryEntries(snap, work.jobs, now)}
		s.cache.entries.Store(e)
	}
	return matchEntries(snap, e.all, q, now)
}

// ends names the end of a lease, or says that the server gave none.
func ends(l ddi.Lease) string {
	if l.End >= math.MaxUint32 {
		return " · no end given"
	}
	return " · ends " + time.Unix(l.End, 0).UTC().Format(time.RFC3339)
}
