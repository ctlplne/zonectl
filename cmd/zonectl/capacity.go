// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// A worksheet never authorizes a write. Only the two symbolic inputs are
// connected to live site data. CIDRs are arithmetic on the supplied lists.
type capacityReport struct {
	ddi.Capacity
	Mode    string
	Sources []ddi.Source
}

func (s *Server) capacity(ctx context.Context, w http.ResponseWriter, r *http.Request, u User) {
	var input ddi.SpaceRequest
	if !readInput(r.Body, fields{
		"Block": &input.Block, "Bits": &input.Bits, "Used": &input.Used, "Excluded": &input.Excluded,
		"Target": &input.Target, "TargetUsed": &input.TargetUsed,
	}) {
		send(w, 400, "Provide Block, integer Bits, Used, Excluded, Target and TargetUsed. Use empty strings for empty lists.")
		return
	}
	out := capacityReport{Mode: "worksheet", Sources: []ddi.Source{}}
	input.Block = strings.TrimSpace(input.Block)
	if (input.Block == "site" || input.Block == "delegated") && u.Role != "operator" {
		send(w, 403, "Only an operator can request a live capacity check.")
		return
	}
	switch input.Block {
	case "site":
		at := time.Now().UTC()
		var snap ddi.Snapshot
		var claims []ddi.Assignment
		err := s.DB.Do(ctx, false, func(tx *store.Tx) error {
			var e error
			snap, claims, e = s.planInputs(ctx, tx, "", true)
			return e
		})
		if err != nil || snap.Scope != s.Provider.Scope || addInventory(&input, snap, claims, s.Delegated, time.Now()) != nil {
			send(w, 409, "Save a plan and check all lease, claim and DNS sources for this site before calculating capacity.")
			return
		}
		out.Mode = "site"
		out.Sources = slices.Clone(snap.Sources)
		out.Sources = append(out.Sources, ddi.Source{
			System: "Saved plan and claims", Location: snap.Scope.Site + "/" + snap.Scope.View,
			Observed: at, Expires: at.Add(30 * time.Second),
		})
		// Keep the earliest observation of each lookup path. Collect uses
		// the same freshness window for every question on the path.
		for _, role := range []string{"authority", "resolver"} {
			var first ddi.Source
			for _, a := range snap.Answers {
				if a.Source.System == role && (first.Expires.IsZero() || a.Source.Expires.Before(first.Expires)) {
					first = a.Source
				}
			}
			out.Sources = append(out.Sources, first)
		}
		if snap.Peer != nil {
			out.Sources = append(out.Sources, snap.Peer.Source)
		}
		if snap.IPAM != nil {
			out.Sources = append(out.Sources, snap.IPAM.Source)
		}
		if snap.Replication != nil {
			out.Sources = append(out.Sources, snap.Replication.Source)
		}
	case "delegated":
		if s.IPv6 == nil {
			send(w, 409, "No authorized IPv6 delegation pool is configured.")
			return
		}
		v6 := s.Provider.Collect6(ctx, *s.IPv6)
		if _, err := v6.Usage(time.Now()); err != nil {
			send(w, 409, "Fresh Kea coverage is required for the delegated pool.")
			return
		}
		if input.Bits != int64(v6.Scope.DelegatedBits) {
			send(w, 400, "Use the configured delegation length for this pool.")
			return
		}
		input.Block = v6.Scope.Delegation
		items := []string{input.Used}
		for _, l := range v6.Leases {
			if l.Type == "IA_PD" {
				items = append(items, l.Resource)
			}
		}
		input.Used = strings.Join(items, "\n")
		out.Mode = "delegated"
		out.Sources = []ddi.Source{v6.Source}
	}
	result, err := ddi.PreviewSpace(input)
	if err != nil {
		send(w, 400, err.Error())
		return
	}
	for _, source := range out.Sources {
		if !source.Fresh(time.Now()) {
			send(w, 409, "Source data expired during this calculation. Run it again.")
			return
		}
	}
	out.Capacity = result
	switch out.Mode {
	case "site":
		out.Notes = append(out.Notes, "Includes the saved plan, protected claims, Kea pools, reservations and leases, the delegated reservation range and observed DNS usage for this site.")
	case "delegated":
		out.Notes = append(out.Notes, "Every observed delegated prefix is counted, including expired entries. Confirm live peer authority and all reservations before use.")
	default:
		out.Notes = append(out.Notes, "Only your worksheet inputs were used. No site inventory was read.")
	}
	send(w, 200, out)
}

func addInventory(req *ddi.SpaceRequest, s ddi.Snapshot, claims []ddi.Assignment, delegated ddi.Range, now time.Time) error {
	incomplete := errors.New("missing or incomplete site usage")
	if s.Scope.Validate() != nil || !s.Complete(now) || len(s.Plan) == 0 || len(s.Answers) != 4*len(s.Plan) || len(s.Network.Pools) == 0 {
		return incomplete
	}
	p := netip.MustParsePrefix(s.Scope.Prefix)
	addresses := map[string]bool{}
	address := ddi.AddressType(p.Addr().String())
	add := func(raw string, required bool) bool {
		ip, e := netip.ParseAddr(raw)
		if e != nil || ip.BitLen() != p.Addr().BitLen() {
			return false
		}
		if p.Contains(ip) {
			addresses[ip.String()] = true
			return true
		}
		return !required
	}
	for _, group := range [][]ddi.Assignment{s.Plan, s.Network.Reservations, claims} {
		for _, a := range group {
			if !add(a.Address, true) {
				return incomplete
			}
		}
	}
	for _, l := range s.Network.Leases {
		if !add(l.Address, true) {
			return incomplete
		}
	}
	// Collect emits four ordered observations per plan row. Apply the
	// same independent coverage test used for device verification.
	for i, a := range s.Plan {
		one := s
		one.Answers = s.Answers[4*i : 4*i+4]
		if !one.HasDNSPaths(a, now) {
			return incomplete
		}
		for _, answer := range one.Answers {
			if answer.Status != "NOERROR" && answer.Status != "NXDOMAIN" ||
				len(answer.Values) == 0 && answer.NegativeTTL == nil ||
				len(answer.Values) > 0 && (answer.NegativeTTL != nil || answer.Status != "NOERROR") {
				return incomplete
			}
			if answer.Type == address {
				for _, ip := range answer.Values {
					if !add(ip, false) {
						return incomplete
					}
				}
			}
		}
	}
	for _, record := range s.Records {
		if record.Type == address {
			for _, list := range [][]string{record.Values, record.Disabled} {
				for _, ip := range list {
					if !add(ip, false) {
						return incomplete
					}
				}
			}
		}
		if record.Zone == s.Scope.Reverse {
			if ip := ddi.ReverseAddress(record.Name); ip != "" && !add(ip, false) {
				return incomplete
			}
		}
	}
	ips := make([]string, 0, len(addresses))
	for ip := range addresses {
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	excluded := append(slices.Clone(s.Network.Pools), req.Excluded)
	if s.IPAM != nil {
		if !s.IPAM.Source.Fresh(now) {
			return incomplete
		}
		for _, o := range s.IPAM.Occupied {
			excluded = append(excluded, o.First+"-"+o.Last)
		}
	}
	if delegated != (ddi.Range{}) {
		if _, _, e := delegated.Addresses(s.Scope, s.Network.Pools); e != nil {
			return incomplete
		}
		excluded = append(excluded, delegated.First+"-"+delegated.Last)
	}
	req.Used = strings.Join(append(ips, req.Used), "\n")
	req.Excluded = strings.Join(excluded, "\n")
	req.Block = s.Scope.Prefix
	return nil
}
