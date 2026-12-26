// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Removal struct {
	Before Record
	Remove string
	After  []string
}
type Retirement struct {
	Original, ReservationDigest, SettingsDigest string
	Forward, Reverse                            Removal
	HoldSeconds                                 int64
}
type Hold struct {
	Reasons                           []string
	ID                                string
	CacheUntil, LeaseUntil, HoldUntil int64
	// Notes do not delay the release.
	Notes []string `json:",omitempty"`
}

var ErrDrift = errors.New("ownership or provider state changed, reconcile before retirement")

func (m Removal) Updated() Record {
	r := m.Before
	r.Values = slices.Clone(m.After)
	return r
}

// Match tells whether the approved value is gone. While it is there, its whole
// set must be the approved one, so mixed values, changed TTLs and disabled
// records never silently become a different change. Once it is gone, the rest of
// the set belongs to others, who may change or remove it.
func (m Removal) Match(records []Record) (bool, error) {
	for _, r := range records {
		if r.Name != m.Before.Name || r.Zone != m.Before.Zone || r.Type != m.Before.Type {
			continue
		}
		if Fingerprint(r.ordered()) == Fingerprint(m.Before.ordered()) {
			return false, nil
		}
		if r.holds(m.Remove) {
			return false, ErrDrift
		}
	}
	return true, nil
}

// ordered sorts the values of a set, which have no order of their own. PowerDNS
// can list them differently after a change elsewhere in the zone.
func (r Record) ordered() Record {
	r.Values, r.Disabled = slices.Clone(r.Values), slices.Clone(r.Disabled)
	slices.Sort(r.Values)
	slices.Sort(r.Disabled)
	return r
}

func (r Record) holds(value string) bool {
	return slices.Contains(r.Values, value) || slices.Contains(r.Disabled, value)
}

func removal(records []Record, name, typ, value string, ttl uint32) (Removal, error) {
	for _, r := range records {
		if r.Name != name || r.Type != typ {
			continue
		}
		if len(r.Disabled) > 0 || r.HasComments || r.Policy != "" || r.TTL != ttl || !slices.Contains(r.Values, value) {
			return Removal{}, ErrDrift
		}
		after := slices.DeleteFunc(slices.Clone(r.Values), func(v string) bool { return v == value })
		return Removal{r, value, after}, nil
	}
	return Removal{}, ErrDrift
}
func ReservationDigest(n DHCP, a Assignment) (string, error) {
	if len(n.Reservations) != len(n.ReservationDigests) {
		return "", ErrDrift
	}
	digest := ""
	for i, r := range n.Reservations {
		if r.Address != a.Address && r.Device != a.Device {
			continue
		}
		if digest != "" || r.Address != a.Address || r.Device != a.Device || strings.TrimSuffix(r.Name, ".")+"." != a.Name {
			return "", ErrDrift
		}
		digest = n.ReservationDigests[i]
	}
	return digest, nil
}

// Complete requires fresh forward and reverse zones from the snapshot's zone
// source, the Kea subnet and its leases. Use Managed before any change.
func (s Snapshot) Complete(now time.Time) bool {
	if s.PeerProblem(now) != "" || s.ReplicaProblem(now) != "" || len(s.Sources) != 4 || s.Network.Prefix != s.Scope.Prefix || s.Network.Leases == nil {
		return false
	}
	zones := s.ZoneSource()
	expected := []string{zones + " " + s.Scope.Zone, zones + " " + s.Scope.Reverse, s.DHCPSource() + " subnet", s.DHCPSource() + " leases"}
	for i, src := range s.Sources {
		if !src.Fresh(now) || src.System != expected[i] || src.Location != s.Scope.Site+"/"+s.Scope.View {
			return false
		}
	}
	return true
}

// Managed reports whether zonectl can write this snapshot's zones and
// reservations. Other DNS providers are observed only until the site has a
// validated update grant. Other DHCP servers are always observed only.
func (s Snapshot) Managed() bool {
	return s.DHCPServer == "" && (s.DNS == "" || s.ZoneUpdates) && (s.Peer == nil || s.Peer.Updates)
}

func Retire(p Plan, s Snapshot, verified DHCP, reason string, seconds int64, now time.Time) (Plan, error) {
	a := p.Claim
	if !s.Managed() || s.replicaTarget() != p.Secondary || s.Scope != p.Scope || !s.Complete(now) || s.Network.DDNS || verified.DDNS || seconds < 1 || strings.TrimSpace(reason) == "" || p.Retirement != nil {
		return Plan{}, ErrDrift
	}
	digest, err := ReservationDigest(verified, a)
	if err != nil || digest == "" {
		return Plan{}, ErrDrift
	}
	live, err := ReservationDigest(s.Network, a)
	if err != nil || live != digest {
		return Plan{}, ErrDrift
	}
	rev, _ := dns.ReverseAddr(a.Address)
	f, e := removal(s.Records, a.Name, AddressType(a.Address), a.Address, p.TTL())
	if e != nil {
		return Plan{}, e
	}
	r, e := removal(s.Records, rev, "PTR", a.Name, p.TTL())
	if e != nil {
		return Plan{}, e
	}
	p.Retirement = &Retirement{Fingerprint(p), digest, s.Network.SettingsDigest, f, r, seconds}
	p.Reason = reason
	p.Steps = nil
	for _, m := range []Removal{f, r} {
		after := "absent"
		if len(m.After) > 0 {
			after = fmt.Sprintf("%s TTL %d", strings.Join(m.After, ", "), m.Before.TTL)
		}
		p.Steps = append(p.Steps, Step{s.ZoneSource(), m.Before.Name + " " + m.Before.Type, strings.Join(m.Before.Values, ", "), after, "Re-read the set before requesting restoration."})
	}
	p.Steps = append(p.Steps, Step{"Kea", a.Device, a.Address, "absent", "Keep the live lease on hold."}, Step{"IPAM", a.Address, a.Owner, fmt.Sprintf("hold %ds after lease and cache expiry", seconds), "Recheck ownership and observers before reuse."})
	return p, nil
}

// Removed counts how far the removal is: 1 without the forward value, 2 without
// the reverse value as well, and 3 without the reservation. If somebody else
// removed one of them, its step has nothing left to do. Other settings of the
// subnet can change meanwhile. They are no part of what was approved, and an
// address must not stay on hold for ever because of them.
func (p Plan) Removed(s Snapshot, now time.Time) (int, error) {
	r := p.Retirement
	if r == nil || s.Network.DDNS || s.replicaTarget() != p.Secondary || !s.without(p.Claim).Complete(now) || p.Scope != s.Scope {
		return 0, ErrDrift
	}
	f, err := r.Forward.Match(s.Records)
	if err != nil {
		return 0, err
	}
	v, err := r.Reverse.Match(s.Records)
	if err != nil {
		return 0, err
	}
	reserved := false
	for _, network := range s.networks() {
		d, err := ReservationDigest(network, p.Claim)
		if err != nil || d != "" && d != r.ReservationDigest {
			return 0, ErrDrift
		}
		reserved = reserved || d != ""
	}
	switch {
	case !f:
		return 0, nil
	case !v:
		return 1, nil
	case reserved:
		return 2, nil
	default:
		return 3, nil
	}
}

// SameSet compares two record sets, which have no order.
func SameSet(a, b []string) bool { return sameValues(a, b) }

func sameValues(a, b []string) bool {
	left, right := slices.Clone(a), slices.Clone(b)
	slices.Sort(left)
	slices.Sort(right)
	return slices.Equal(left, right)
}

const (
	endlessLease = 10 * 365 * 24 * 3600 // seconds
	reclaimLate  = 15 * 60
)

func (p Plan) UpdateHold(h Hold, s Snapshot, now time.Time) (Hold, bool) {
	h.Reasons, h.Notes = []string{}, nil
	block := func(msg string) {
		if !slices.Contains(h.Reasons, msg) {
			h.Reasons = append(h.Reasons, msg)
		}
	}
	if p.Retirement == nil || p.Retirement.HoldSeconds < 1 || p.ID == "" || h.ID != "" && (h.ID != p.ID || h.CacheUntil <= 0) {
		block("Check the retirement revision and configured hold period.")
		return h, false
	}
	if h.ID == "" {
		h.ID = p.ID
		h.CacheUntil = now.Unix() + int64(p.TTL())
	}
	if s.replicaTarget() != p.Secondary || s.Scope != p.Scope || !s.Complete(now) {
		block("Refresh provider data for the original site and network.")
	}
	if s.Network.DDNS {
		block("Kea has dynamic DNS enabled. Reconcile DNS ownership before release.")
	}
	if !s.HasDNSPaths(p.Claim, now) {
		block("Repeat both lookups at the authority and resolver for this view.")
	}
	for _, l := range s.leases() {
		if l.Device == p.Claim.Device && l.State == 0 && l.End > now.Unix() {
			// A lease shows what Kea granted, not that the device is still on.
			end := time.Unix(l.End, 0).UTC().Format(time.RFC3339)
			if l.Address == p.Claim.Address {
				h.Notes = append(h.Notes, "The old device holds a lease for this address until "+end+". Turn it off, or request it again if it stays.")
			} else {
				h.Notes = append(h.Notes, "The old device moved to "+l.Address+" and holds a lease there until "+end+". That does not affect "+p.Claim.Address+". Request the device again if it stays.")
			}
		}
		if l.Address != p.Claim.Address {
			continue
		}
		// Kea writes an endless lease as one of 136 years. Waiting for it is
		// pointless, and once it is deleted nothing may remember its end.
		if l.End-l.Start > endlessLease {
			block("Kea granted this lease without an end. Turn the device off, then delete the lease at Kea with lease4-del or lease6-del.")
			continue
		}
		h.LeaseUntil = max(h.LeaseUntil, l.End)
		switch {
		case l.State == 0 && l.End < now.Unix()-reclaimLate:
			block("The lease ended at " + time.Unix(l.End, 0).UTC().Format(time.RFC3339) + " and Kea has not reclaimed it. Check expired-leases-processing at Kea, or delete the lease there.")
		case l.State == 1:
			block("Kea reports a declined address. Resolve the conflict before reuse.")
		case l.State != 2 || l.End > now.Unix():
			block("Wait for Kea to reclaim the lease.")
		}
	}
	// What others keep beside our values is theirs. It must not hold this address
	// for ever, and no device gets an address whose reverse name is in use.
	reverse := p.Retirement.Reverse.Before.Name
	for _, r := range s.Records {
		switch {
		case r.Type == AddressType(p.Claim.Address) && r.holds(p.Claim.Address), r.Name == reverse && r.holds(p.Claim.Name):
			block("Check remaining DNS records with the zone owner.")
		case r.Name == reverse:
			h.Notes = append(h.Notes, "Someone else keeps a "+r.Type+" record at the reverse name ("+strings.Join(append(slices.Clone(r.Values), r.Disabled...), ", ")+"). No device gets "+p.Claim.Address+" while it exists.")
		}
	}
	for _, m := range []Removal{p.Retirement.Forward, p.Retirement.Reverse} {
		for _, v := range m.After {
			if !slices.ContainsFunc(s.Records, func(r Record) bool {
				return r.Name == m.Before.Name && r.Type == m.Before.Type && r.holds(v)
			}) {
				h.Notes = append(h.Notes, m.Before.Name+" "+m.Before.Type+" also had the value "+v+" of someone else, which is gone too. Ask its owner whether that is intended.")
			}
		}
	}
	ours := func(ans Answer) bool {
		return slices.Contains(ans.Values, p.Claim.Address) || ans.Type == "PTR" && slices.ContainsFunc(ans.Values, func(v string) bool { return strings.EqualFold(v, p.Claim.Name) })
	}
	for _, ans := range s.Answers {
		valid := ans.Status == "NOERROR" || ans.Status == "NXDOMAIN" && len(ans.Values) == 0
		if !valid || ours(ans) {
			published := slices.ContainsFunc(s.Answers, func(a Answer) bool {
				return a.Source.System == "authority" && a.Name == ans.Name && a.Type == ans.Type && ours(a)
			})
			from := "The " + ans.Source.System + " "
			values := strings.TrimSuffix(strings.Join(ans.Values, ", "), ".")
			switch {
			case !valid:
				block(from + "gave no usable answer for " + ans.Name + " " + ans.Type + ". Check it, and then check again here.")
			case ans.Source.System == "resolver" && !published:
				block(from + "still remembers " + ans.Name + " " + ans.Type + " " + values + ". Wait until this ends in its cache.")
			case ans.Source.System == "resolver":
				block(from + "still answers " + ans.Name + " " + ans.Type + " with " + strings.Join(ans.Values, ", ") + ", because the authority does.")
			default:
				block(from + "still answers " + ans.Name + " " + ans.Type + " with " + values + ". Check who publishes it.")
			}
			if ans.Source.Fresh(now) && ans.Source.System == "resolver" && len(ans.Values) > 0 {
				h.CacheUntil = max(h.CacheUntil, ans.Source.Observed.Unix()+int64(ans.TTL))
			}
		}
	}
	deadline := max(h.LeaseUntil, h.CacheUntil)
	if deadline > 0 && p.Retirement.HoldSeconds > 1<<63-1-deadline {
		block("Invalid hold deadline. Review the configured duration.")
		return h, false
	}
	h.HoldUntil = deadline + p.Retirement.HoldSeconds
	if now.Unix() < h.HoldUntil {
		block("Wait until the earliest release time and check again.")
	}
	return h, len(h.Reasons) == 0
}
