// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

// PublishTTL is the lifetime of published records unless the site sets another.
const PublishTTL = 20

type Range struct{ First, Last string }
type Request struct{ Name, Device, Owner, Reason, RetireOn string }
type Step struct{ Provider, Target, Before, After, Recovery string }

// planRules is the prerequisite format of new plans. Format 0 fingerprints
// every plan row, record and reservation. Format 1 covers only what the change
// needs. Format 2 also ignores the serial number of PowerDNS zones, which rises
// with zonectl's own writes. A plan keeps the format it was approved with, so
// work in progress survives an upgrade.
const planRules = 2

type Plan struct {
	Rules int `json:",omitempty"`
	// RecordTTL is the approved lifetime of both records. Zero means PublishTTL.
	RecordTTL                       uint32 `json:",omitempty"`
	Secondary                       string `json:",omitempty"`
	Retirement                      *Retirement
	ID, Requester, Reason, RetireOn string
	Scope                           Scope
	Claim                           Assignment
	Steps                           []Step
	Prerequisites                   string
}

// TTL is the lifetime with which this change publishes its records. A later
// change of the site's setting does not alter an approved plan.
func (p Plan) TTL() uint32 {
	if p.RecordTTL > 0 {
		return p.RecordTTL
	}
	return PublishTTL
}

func Fingerprint(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (r Range) Addresses(s Scope, pools []string) (netip.Addr, netip.Addr, error) {
	var bad = errors.New("dedicated reservation range must be inside scope and outside all known pools")
	lo, e := netip.ParseAddr(r.First)
	hi, e2 := netip.ParseAddr(r.Last)
	p, pe := netip.ParsePrefix(s.Prefix)
	if pe != nil || !managedSize(p) || e != nil || e2 != nil || !p.Contains(lo) || !p.Contains(hi.Next()) || hi.Less(lo) || lo == p.Addr() || pools == nil {
		return lo, hi, bad
	}
	for _, pool := range pools {
		x, y, err := PoolRange(pool)
		if err != nil || !p.Contains(x) || !p.Contains(y) || (!y.Less(lo) && !hi.Less(x)) {
			return lo, hi, bad
		}
	}
	return lo, hi, nil
}

// Propose requires a separately delegated range. Missing data is never an allocation policy.
func Propose(s Snapshot, delegated Range, existing []Assignment, req Request, actor, id string, now time.Time) (Plan, error) {
	if len(req.Owner) > 200 || len(req.Reason) > 500 || strings.ContainsFunc(req.Owner+req.Reason, unicode.IsControl) {
		return Plan{}, errors.New("write the owner in one line of up to 200 bytes and the reason in one of up to 500")
	}
	return buildPlan(s.ordered(), delegated, existing, req, actor, id, now, "", planRules, s.RecordTTL)
}

func (s Snapshot) ordered() Snapshot {
	s.Records = slices.Clone(s.Records)
	for i, r := range s.Records {
		if len(r.Values) > 1 || len(r.Disabled) > 1 {
			s.Records[i] = r.ordered()
		}
	}
	return s
}

// Revalidate keeps the address assigned at proposal time. A newly available
// lower address must never redirect an approved change or strand its work.
func (p Plan) Revalidate(s Snapshot, delegated Range, other []Assignment, now time.Time) error {
	a := p.Claim
	// Plans of earlier versions took the values of a set as the server listed them.
	for _, view := range []Snapshot{s.ordered(), s} {
		fresh, err := buildPlan(view, delegated, other, Request{a.Name, a.Device, a.Owner, p.Reason, p.RetireOn}, p.Requester, p.ID, now, a.Address, p.Rules, p.RecordTTL)
		if err == nil && Fingerprint(fresh) == Fingerprint(p) {
			return nil
		}
	}
	return errors.New("the held claim or its prerequisites changed")
}

// ErrReadOnlyZones rejects requests on a site whose zones zonectl only observes.
var ErrReadOnlyZones = errors.New("this site's DNS zones are read-only. An operator must grant updates before a device request")

func buildPlan(s Snapshot, delegated Range, existing []Assignment, req Request, actor, id string, now time.Time, held string, rules int, ttl uint32) (Plan, error) {
	var plan Plan
	if rules < 0 || rules > planRules {
		return plan, errors.New("this plan needs a newer zonectl version")
	}
	if err := s.Scope.Validate(); err != nil {
		return plan, err
	}
	name, ne := Host(req.Name)
	mac, me := s.Scope.Identifier(req.Device)
	typ := "A"
	if s.Scope.V6() {
		typ = "AAAA"
	}
	end, te := time.Parse(time.DateOnly, req.RetireOn)
	if ne != nil || !s.Scope.InZone(name) || me != nil || te != nil || !end.After(now) || strings.TrimSpace(req.Owner) == "" || strings.TrimSpace(req.Reason) == "" || actor == "" || id == "" {
		return plan, errors.New("provide an authorized hostname, device identifier, owner, reason and future retirement date")
	}
	missing := errors.New("refresh the complete address plan and serving sources before allocation")
	if len(s.Plan) == 0 || !s.Complete(now) {
		return plan, missing
	}
	if s.DHCPServer != "" {
		return plan, errors.New("zonectl only reads " + s.DHCPServer + ". Make this change there")
	}
	if s.Peer != nil && !s.Peer.Updates {
		return plan, ErrReadOnlyPair
	}
	if !s.Managed() {
		return plan, ErrReadOnlyZones
	}
	if s.IPAM != nil && !s.IPAM.Source.Fresh(now) {
		return plan, errors.New("read the external address plan again before allocation")
	}
	if s.Network.DDNS {
		return plan, errors.New("Kea has dynamic DNS enabled. Reconcile DNS ownership before requesting a static device")
	}
	// A reservation applies the same way behind a relay, and beside a class that
	// only adds options.
	for _, d := range s.networks() {
		if len(d.Restricts) > 0 {
			return plan, errors.New("a reserved device might not be served here. " + strings.Join(d.Restricts, ". "))
		}
	}
	lo, hi, err := delegated.Addresses(s.Scope, s.Network.Pools)
	if err != nil {
		return plan, err
	}
	if held != "" {
		ip, err := netip.ParseAddr(held)
		if err != nil || ip.Less(lo) || hi.Less(ip) {
			return plan, errors.New("held address is outside the reservation range")
		}
		lo, hi = ip, ip
	}
	used := map[string]bool{}
	collision := errors.New("device identifier or name already in use")
	for _, list := range [][]Assignment{s.Plan, s.Network.Reservations, existing} {
		for _, a := range list {
			if a.Address == "" || a.Device == "" {
				return plan, missing
			}
			if a.Device == mac || strings.EqualFold(strings.TrimSuffix(a.Name, "."), strings.TrimSuffix(name, ".")) {
				return plan, collision
			}
			used[a.Address] = true
		}
	}
	for _, a := range s.Network.Nearby {
		if a.Device == mac {
			return plan, errors.New("this device already has a reservation at " + a.Address + " in the same shared network " + s.Network.Shared + ". Remove that first")
		}
	}
	if s.IPAM.identifies(name, mac) {
		return plan, collision
	}
	for _, l := range s.leases() {
		// A device that is online on another address moves to the reserved one when
		// it renews. Only a declined address needs somebody first.
		if l.Device == mac && l.State == 1 {
			return plan, errors.New("this device declined " + l.Address + ". Find the other device on that address first")
		}
		used[l.Address] = true
	}
	soa := map[string]bool{}
	owners := map[string]bool{}
	var cuts []Record
	for _, r := range s.Records {
		if r.Type == "SOA" && r.Name == r.Zone && len(r.Values) == 1 {
			soa[r.Zone] = true
		}
		if s.DNS == BIND9 && r.Type == "DNSKEY" {
			return plan, errors.New("signed BIND 9 zones are read-only")
		}
		if r.Name == name && !r.Beside(typ) || r.governs(name) {
			return plan, collision
		}
		if r.governs("") {
			cuts = append(cuts, r)
		}
		owners[r.Name] = true
		for _, v := range append(append([]string{}, r.Values...), r.Disabled...) {
			if r.Type == typ {
				used[v] = true
			}
			if r.Type == "PTR" && strings.EqualFold(v, name) {
				return plan, collision
			}
		}
	}
	if !soa[s.Scope.Zone] || !soa[s.Scope.Reverse] {
		return plan, missing
	}
	for ip := lo; ip.Compare(hi) <= 0; ip = ip.Next() {
		addr := ip.String()
		rev, _ := dns.ReverseAddr(addr)
		taken, err := s.IPAM.blocks(ip)
		if err != nil {
			return plan, missing
		}
		if taken || used[addr] || owners[rev] || slices.ContainsFunc(cuts, func(r Record) bool { return r.governs(rev) }) {
			continue
		}
		claim := Assignment{Address: addr, Name: name, Device: mac, Owner: req.Owner}
		return Plan{Rules: rules, RecordTTL: ttl, Secondary: s.replicaTarget(), ID: id, Requester: actor, Reason: req.Reason, RetireOn: req.RetireOn, Scope: s.Scope, Claim: claim,
			Prerequisites: s.prerequisites(delegated, name, rev, rules),
			Steps: []Step{
				{"IPAM", addr, "unclaimed", req.Owner, "Hold while any observation is uncertain."},
				{"Kea", mac, "absent", addr + " " + strings.TrimSuffix(name, ".") + s.pairText() + s.Network.mayAdd(), "Remove only the matching reservation. Keep any live lease on hold."},
				{s.ZoneSource(), name + " " + typ, "absent", fmt.Sprintf("%s TTL %d", addr, Plan{RecordTTL: ttl}.TTL()), "Remove only this " + typ + " value after readback."},
				{s.ZoneSource(), rev + " PTR", "absent", fmt.Sprintf("%s TTL %d", name, Plan{RecordTTL: ttl}.TTL()), "Remove only this PTR value after readback."},
			}}, nil
	}
	return plan, errors.New("no eligible address in the reservation range")
}

// pairText tells the approver that a change goes to two servers.
func (s Snapshot) pairText() string {
	if s.Peer == nil || s.Network.HA == nil || s.Peer.Network.HA == nil {
		return ""
	}
	return " at " + s.Network.HA.Member + " and " + s.Peer.Network.HA.Member
}

// mayAdd tells the approver which classes could add options for this device.
// zonectl never evaluates their tests.
func (d DHCP) mayAdd() string {
	var out []string
	for _, c := range d.Classes {
		out = append(out, c.Name)
	}
	if len(out) == 0 {
		return ""
	}
	return ". Kea may add options from class " + strings.Join(out, ", ")
}

// governs reports whether a delegation, DNAME or wildcard controls this name.
// With an empty name it reports whether the record can control any name.
func (r Record) governs(name string) bool {
	parent := r.Name
	switch {
	case r.Type == "NS" && r.Name != r.Zone, r.Type == "DNAME":
	case strings.HasPrefix(r.Name, "*."):
		parent = r.Name[2:]
	default:
		return false
	}
	return name == "" || dns.IsSubDomain(parent, name)
}

// prerequisites identifies what must stay the same between approval and use.
// Collisions with names, devices, addresses, leases and records are checked
// against live data on every rebuild, so unrelated edits do not belong here.
func (s Snapshot) prerequisites(delegated Range, name, reverse string, rules int) string {
	if rules == 0 {
		return Fingerprint([]any{s.Scope, delegated, s.Plan, s.stableRecords(rules), s.Network.Prefix, s.Network.Pools, s.Network.Reservations, s.Network.SettingsDigest, s.Network.ReservationDigests})
	}
	policy := []Record{}
	for _, r := range s.stableRecords(rules) {
		if r.Name == r.Zone && (r.Type == "SOA" || r.Type == "NS") {
			policy = append(policy, r)
		}
	}
	parts := []any{rules, s.Scope, delegated, name, reverse, policy, s.Network.Prefix, s.Network.Pools, s.Network.SettingsDigest}
	if s.Peer != nil {
		parts = append(parts, s.Peer.Network.SettingsDigest)
	}
	return Fingerprint(parts)
}

// stableRecords drops the SOA serial. Providers raise it on each update, so an
// approved change would otherwise invalidate itself. Every other zone difference
// still changes the prerequisites. Formats 0 and 1 kept the serial of PowerDNS.
func (s Snapshot) stableRecords(rules int) []Record {
	if s.DNS == "" && rules < 2 {
		return s.Records
	}
	out := slices.Clone(s.Records)
	for i, r := range out {
		if r.Type != "SOA" {
			continue
		}
		values := slices.Clone(r.Values)
		for n, v := range values {
			if f := strings.Fields(v); len(f) == 7 {
				f[2] = "serial"
				values[n] = strings.Join(f, " ")
			}
		}
		out[i].Values = values
	}
	return out
}
