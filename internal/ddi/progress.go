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
	var reserved, forward, reverse bool
	changed := errors.New("provider state or prerequisites changed, reconcile before continuing")
	base := s
	base.Records = nil
	base.Network.Reservations = nil
	base.Network.ReservationDigests = nil
	if len(s.Network.ReservationDigests) != len(s.Network.Reservations) {
		return 0, changed
	}
	for i, r := range s.Network.Reservations {
		if r.Address == a.Address || r.Device == a.Device {
			if reserved || r.Address != a.Address || r.Device != a.Device || strings.TrimSuffix(r.Name, ".") != strings.TrimSuffix(a.Name, ".") {
				return 0, changed
			}
			reserved = true
			continue
		}
		base.Network.Reservations = append(base.Network.Reservations, r)
		base.Network.ReservationDigests = append(base.Network.ReservationDigests, s.Network.ReservationDigests[i])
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
	base.Network.Leases = []Lease{}
	for _, l := range s.Network.Leases {
		if reserved && l.Device == a.Device && l.Address == a.Address && l.State == 0 {
			continue
		}
		base.Network.Leases = append(base.Network.Leases, l)
	}
	if s.Network.Leases == nil {
		return 0, changed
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
