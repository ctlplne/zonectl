// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"github.com/miekg/dns"
	"strings"
	"time"
)

// Progress recognizes only a prefix of the approved operations. Reconstruct
// the original inputs without those effects, then compare the exact revision.
func Progress(p Plan, s Snapshot, delegated Range, other []Assignment, now time.Time) (int, error) {
	a := p.Claim
	rev, _ := dns.ReverseAddr(a.Address)
	var forward, reverse bool
	changed := errors.New("provider state or prerequisites changed, reconcile before continuing")
	// A pair of DHCP servers gets the reservation one after the other. It counts
	// once both have it.
	reserved, begun := true, false
	base := s
	base.Records = nil
	strip := func(from DHCP) (DHCP, bool) {
		out, found := from, false
		out.Reservations, out.ReservationDigests = nil, nil
		if len(from.ReservationDigests) != len(from.Reservations) {
			return out, false
		}
		for i, r := range from.Reservations {
			if r.Address == a.Address || r.Device == a.Device {
				if found || r.Address != a.Address || r.Device != a.Device || strings.TrimSuffix(r.Name, ".") != strings.TrimSuffix(a.Name, ".") {
					return out, false
				}
				found = true
				continue
			}
			out.Reservations = append(out.Reservations, r)
			out.ReservationDigests = append(out.ReservationDigests, from.ReservationDigests[i])
		}
		reserved, begun = reserved && found, begun || found
		return out, true
	}
	var ok bool
	if base.Network, ok = strip(s.Network); !ok {
		return 0, changed
	}
	if s.Peer != nil {
		peer := *s.Peer
		if peer.Network, ok = strip(peer.Network); !ok {
			return 0, changed
		}
		base.Peer = &peer
	}
	for _, r := range s.Records {
		if r.Name == a.Name && r.Beside(AddressType(a.Address)) {
			base.Records = append(base.Records, r)
			continue
		}
		if r.Name == a.Name || r.Name == rev {
			if len(r.Values) != 1 || len(r.Disabled) != 0 || r.TTL != p.TTL() {
				return 0, changed
			}
			switch {
			case !forward && r.Name == a.Name && r.Zone == s.Scope.Zone && r.Type == AddressType(a.Address) && r.Values[0] == a.Address:
				forward = true
			case !reverse && r.Name == rev && r.Zone == s.Scope.Reverse && r.Type == "PTR" && r.Values[0] == a.Name:
				reverse = true
			default:
				return 0, changed
			}
			continue
		}
		base.Records = append(base.Records, r)
	}
	if reverse && !forward || forward && !reserved {
		return 0, changed
	}
	if s.Network.Leases == nil {
		return 0, changed
	}
	// As soon as one server has the reservation, the device can use its address.
	own := func(list []Lease) []Lease {
		out := []Lease{}
		for _, l := range list {
			if !begun || l.Device != a.Device || l.Address != a.Address || l.State != 0 {
				out = append(out, l)
			}
		}
		return out
	}
	base.Network.Leases = own(s.Network.Leases)
	if base.Peer != nil && s.Peer.Network.Leases != nil {
		base.Peer.Network.Leases = own(s.Peer.Network.Leases)
	}
	if p.Revalidate(base, delegated, other, now) != nil {
		return 0, changed
	}
	switch {
	case reverse:
		return 3, nil
	case forward:
		return 2, nil
	case reserved:
		return 1, nil
	default:
		return 0, nil
	}
}
