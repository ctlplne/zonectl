// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// KeaStatus is what one server of a pair says about itself, and what it last
// heard of its partner. The remote fields alone do not prove replication.
type KeaStatus struct {
	Member, Partner, Mode, Role, State, LastState string
	InTouch                                       bool
	// Serves names the servers whose devices this one answers now. The standby
	// normally answers none. It is null if an earlier version read the pair.
	Serves []string
}
type KeaPeer struct {
	Source  Source
	Network DHCP
	// Updates is set once an operator let zonectl change both servers.
	Updates bool `json:",omitempty"`
}

// ErrReadOnlyPair rejects requests on a site whose DHCP pair is only observed.
var ErrReadOnlyPair = errors.New("redundant DHCP is read-only here. An operator must grant changes at both servers before a device request")

// Duty names the servers whose devices this one answers in normal operation.
func (k KeaStatus) Duty() []string {
	if k.Role == "standby" {
		return []string{}
	}
	return []string{k.Member}
}

// AtWork tells whether the server sees its pair in normal operation.
func (k KeaStatus) AtWork() bool { return k.InTouch && k.State == k.Mode }

// The kinds of pair that Kea calls normal, and the role of the second server.
var pairModes = map[string]string{"hot-standby": "standby", "load-balancing": "secondary"}

// PairMode tells whether zonectl understands this kind of pair, and which role
// the server has that is not the primary one.
func PairMode(mode string) (second string, ok bool) { second, ok = pairModes[mode]; return }

// pairGrace is how long two servers may differ about a lease. A device waits
// until both know it, so a difference can only be what happened between the two
// reads.
const pairGrace = 60 // seconds

// over tells whether a lease no longer binds anybody. Each server clears such
// leases by itself, at its own time.
func (l Lease) over(now int64) bool { return l.State == 2 || l.State == 0 && l.End <= now }

// leasesApart names an address on which two servers disagree for longer than a
// moment.
func leasesApart(a, b []Lease, now int64) string {
	if a == nil || b == nil {
		return "every address"
	}
	index := func(list []Lease) (map[string]Lease, string) {
		out := map[string]Lease{}
		for _, l := range list {
			if _, twice := out[l.Address]; twice {
				return nil, l.Address
			}
			out[l.Address] = l
		}
		return out, ""
	}
	left, twice := index(a)
	right, again := index(b)
	if twice+again != "" {
		return twice + again
	}
	for _, l := range slices.Concat(a, b) {
		x, here := left[l.Address]
		y, there := right[l.Address]
		if here && there && x == y || (!here || x.over(now)) && (!there || y.over(now)) || max(x.Start, y.Start) >= now-pairGrace {
			continue
		}
		return l.Address
	}
	return ""
}

// PeerProblem compares what both servers of a pair say when zonectl asks each of
// them. What one of them last heard of the other can be a heartbeat old.
func (s Snapshot) PeerProblem(now time.Time) string {
	a, peer := s.Network, s.Peer
	if peer == nil && a.HA == nil {
		return ""
	}
	if peer == nil {
		return "This DHCP server is one of a redundant pair. Name the other one as PeerSocket, so that zonectl sees both."
	}
	if peer.Source.System != "Kea peer" || peer.Source.Location != s.Scope.Site+"/"+s.Scope.View || !peer.Source.Fresh(now) {
		return "The second DHCP server could not be read. " + cmp.Or(Sentence(peer.Source.Problem), "The last reading is too old.")
	}
	b := peer.Network
	if a.HA == nil || b.HA == nil {
		return "A Kea peer did not report its HA configuration."
	}
	if a.HA.Member == "" || b.HA.Member == "" || a.HA.Member == b.HA.Member || a.HA.Partner != b.HA.Member || b.HA.Partner != a.HA.Member || a.HA.Role == b.HA.Role || a.HA.Mode != b.HA.Mode {
		return "The observed Kea members do not form the configured pair."
	}
	second, known := PairMode(a.HA.Mode)
	for _, x := range []*KeaStatus{a.HA, b.HA} {
		if !known || x.Role != "primary" && x.Role != second || !x.AtWork() {
			return fmt.Sprintf("The Kea pair is outside normal %s. %s is in the state %s, %s in the state %s.", strings.ReplaceAll(a.HA.Mode, "-", " "), a.HA.Member, a.HA.State, b.HA.Member, b.HA.State)
		}
	}
	if problem := servedTwice(a.HA, b.HA); problem != "" {
		return problem
	}
	if list := settingsApart(s.Scope, a, b); len(list) > 0 {
		return "The supported subnet settings or reservations differ between Kea peers: " + strings.Join(list, ", ") + "."
	}
	if address := leasesApart(a.Leases, b.Leases, now.Unix()); address != "" {
		return "The Kea peers disagree about the lease of " + address + ". Repeat the read. If it stays, check the replication between them."
	}
	return ""
}

// servedTwice tells whether both servers answer the same devices, or none does,
// although the pair is in its normal state.
func servedTwice(a, b *KeaStatus) string {
	if a.Serves == nil && b.Serves == nil {
		return "" // observed by an earlier version
	}
	for _, x := range [][2]*KeaStatus{{a, b}, {b, a}} {
		one, other := x[0], x[1]
		if slices.Contains(one.Serves, other.Member) {
			return one.Member + " also answers the devices of " + other.Member + ". Two servers that answer the same devices can give one address twice. The next change of zonectl ends this, and so does ha-scopes at " + one.Member + "."
		}
		if len(one.Duty()) > 0 && !slices.Contains(one.Serves, one.Member) {
			return "No server answers the devices of " + one.Member + ", although the pair is in its normal state. Check ha-scopes at both servers."
		}
	}
	return ""
}

// settingsApart names what two servers of a pair have set differently.
func settingsApart(scope Scope, a, b DHCP) (out []string) {
	for _, x := range []struct {
		name string
		same bool
	}{
		{"dynamic DNS", a.DDNS == b.DDNS},
		{"the subnet", a.Prefix == scope.Prefix && a.Prefix == b.Prefix},
		{"lease times", a.Lifetime == b.Lifetime && a.Renew == b.Renew && a.Rebind == b.Rebind},
		{"pools", slices.Equal(a.Pools, b.Pools)},
		{"relays", slices.Equal(a.Relays, b.Relays)},
		{"client classes", Fingerprint(a.Classes) == Fingerprint(b.Classes)},
		{"options", Fingerprint(a.Options) == Fingerprint(b.Options)},
	} {
		if !x.same {
			out = append(out, x.name)
		}
	}
	type entry struct{ address, device, name, digest string }
	entries := func(d DHCP) map[entry]string {
		all := map[entry]string{}
		for i, r := range d.Reservations {
			digest := ""
			if i < len(d.ReservationDigests) {
				digest = d.ReservationDigests[i]
			}
			all[entry{r.Address, r.Device, r.Name, digest}] = r.Address
		}
		return all
	}
	x, y := entries(a), entries(b)
	seen := map[string]bool{}
	for _, side := range [][2]map[entry]string{{x, y}, {y, x}} {
		for key, address := range side[0] {
			if _, both := side[1][key]; !both {
				seen["the reservation of "+address] = true
			}
		}
	}
	names := []string{}
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("%d more", len(names)-3))
	}
	if len(names) == 0 && (len(a.Reservations) != len(b.Reservations) || len(x) != len(a.Reservations)) {
		names = append(names, "the number of reservations")
	}
	return append(out, names...)
}

// leases lists what either DHCP server of the site knows. Whoever gives out an
// address or frees one must heed both.
func (s Snapshot) leases() []Lease {
	if s.Peer == nil || s.Network.Leases == nil {
		return s.Network.Leases
	}
	type holder struct {
		address, device string
		state           int
	}
	out := slices.Clone(s.Network.Leases)
	known := map[holder]int{}
	for i, l := range out {
		known[holder{l.Address, l.Device, l.State}] = i
	}
	for _, l := range s.Peer.Network.Leases {
		if i, ok := known[holder{l.Address, l.Device, l.State}]; !ok {
			out = append(out, l)
		} else if l.End > out[i].End {
			out[i] = l
		}
	}
	return out
}

// networks lists the subnet as each DHCP server of the site has it.
func (s Snapshot) networks() []DHCP {
	if s.Peer == nil {
		return []DHCP{s.Network}
	}
	return []DHCP{s.Network, s.Peer.Network}
}

// without returns the snapshot as if no server had a reservation of this device.
// A change reaches the servers of a pair one after the other, so in between they
// differ, but only in this.
func (s Snapshot) without(a Assignment) Snapshot {
	strip := func(d DHCP) DHCP {
		if len(d.ReservationDigests) != len(d.Reservations) {
			return d
		}
		list, digests := d.Reservations, d.ReservationDigests
		d.Reservations, d.ReservationDigests = nil, nil
		for i, r := range list {
			if r.Address != a.Address || r.Device != a.Device {
				d.Reservations = append(d.Reservations, r)
				d.ReservationDigests = append(d.ReservationDigests, digests[i])
			}
		}
		return d
	}
	s.Network = strip(s.Network)
	if s.Peer != nil {
		peer := *s.Peer
		peer.Network = strip(peer.Network)
		s.Peer = &peer
	}
	return s
}

// Aside leaves out the reservations that other changes have brought to only one
// server of a pair so far. Each of those changes finds its own way on, so they are
// no reason to stop this one.
func (s Snapshot) Aside(others []Assignment) Snapshot {
	if s.Peer == nil {
		return s
	}
	for _, a := range others {
		if has := Reserved(a); has(s.Network) != has(s.Peer.Network) {
			s = s.without(a)
		}
	}
	return s
}

// Turn says at which DHCP server a change goes on.
type Turn struct {
	Server string // its name in the pair, or nothing if it works alone
	Peer   bool   // it is the one that the site profile calls the peer
	Digest string // its configuration as it was read
}

// Turn picks the server for the next step. In a pair the second server comes
// first, so that the primary one goes on answering until the other has proved
// that it accepts the change.
func (s Snapshot) Turn(done func(DHCP) bool) Turn {
	first := Turn{Digest: s.Network.ConfigDigest}
	if s.Peer == nil || s.Network.HA == nil || s.Peer.Network.HA == nil {
		return first
	}
	first.Server = s.Network.HA.Member
	last := Turn{s.Peer.Network.HA.Member, true, s.Peer.Network.ConfigDigest}
	network := s.Network
	if s.Network.HA.Role == "primary" {
		first, last, network = last, first, s.Peer.Network
	}
	if done(network) {
		return last
	}
	return first
}

// Anywhere tells whether a DHCP server of the site is already as wanted. A change
// that has begun must go on, also in a freeze, because a pair cannot stay unequal.
func (s Snapshot) Anywhere(done func(DHCP) bool) bool { return slices.ContainsFunc(s.networks(), done) }

// Reserved tells whether a server has the reservation of this device.
func Reserved(a Assignment) func(DHCP) bool {
	return func(d DHCP) bool {
		digest, err := ReservationDigest(d, a)
		return err == nil && digest != ""
	}
}

// Unreserved tells whether a server has no reservation of this device.
func Unreserved(a Assignment) func(DHCP) bool {
	return func(d DHCP) bool {
		digest, err := ReservationDigest(d, a)
		return err == nil && digest == ""
	}
}
