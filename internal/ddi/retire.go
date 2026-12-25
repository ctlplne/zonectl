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

// Match returns true after exactly the approved removal. Mixed values, changed
// TTLs and disabled records never silently become a different change.
func (m Removal) Match(records []Record) (bool, error) {
	for _, r := range records {
		if r.Name != m.Before.Name || r.Zone != m.Before.Zone {
			continue
		}
		if r.Type == "CNAME" {
			return false, ErrDrift
		}
		if r.Type != m.Before.Type {
			continue
		}
		if Fingerprint(r) == Fingerprint(m.Before) {
			return false, nil
		}
		if len(m.After) > 0 && Fingerprint(r) == Fingerprint(m.Updated()) {
			return true, nil
		}
		return false, ErrDrift
	}
	if len(m.After) == 0 {
		return true, nil
	}
	return false, ErrDrift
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
func (s Snapshot) Managed() bool { return s.DHCPServer == "" && (s.DNS == "" || s.ZoneUpdates) }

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
func (p Plan) Removed(s Snapshot, now time.Time) (int, error) {
	r := p.Retirement
	if r == nil || s.Network.DDNS || s.replicaTarget() != p.Secondary || !s.Complete(now) || p.Scope != s.Scope || r.SettingsDigest != s.Network.SettingsDigest {
		return 0, ErrDrift
	}
	f, err := r.Forward.Match(s.Records)
	if err != nil {
		return 0, err
	}
	v, err := r.Reverse.Match(s.Records)
	if err != nil || v && !f {
		return 0, ErrDrift
	}
	d, err := ReservationDigest(s.Network, p.Claim)
	if err != nil || d != "" && d != r.ReservationDigest || d == "" && !v {
		return 0, ErrDrift
	}
	switch {
	case d == "":
		return 3, nil
	case v:
		return 2, nil
	case f:
		return 1, nil
	default:
		return 0, nil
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
	for _, l := range s.Network.Leases {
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
	for _, r := range s.Records {
		if r.Name == p.Retirement.Reverse.Before.Name || r.Type == AddressType(p.Claim.Address) && (slices.Contains(r.Values, p.Claim.Address) || slices.Contains(r.Disabled, p.Claim.Address)) {
			block("Check remaining DNS records with the zone owner.")
		}
	}
	for _, ans := range s.Answers {
		valid := ans.Status == "NOERROR" || ans.Status == "NXDOMAIN" && len(ans.Values) == 0
		unchanged := ans.Type == AddressType(p.Claim.Address) && sameValues(ans.Values, p.Retirement.Forward.After) || ans.Type == "PTR" && len(ans.Values) == 0
		if !valid || !unchanged || slices.Contains(ans.Values, p.Claim.Address) {
			block("DNS still differs from the approved result. Recheck publication and cache expiry.")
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
