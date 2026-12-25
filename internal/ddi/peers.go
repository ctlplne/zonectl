// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"time"
)

// KeaStatus is a projection of one server's local status and its peer's last
// reported state. The remote fields alone do not prove replication.
type KeaStatus struct {
	Member, Partner, Mode, Role, State, LastState string
	InTouch                                       bool
}
type KeaPeer struct {
	Source  Source
	Network DHCP
}

func compareLeases(a, b []Lease) bool {
	if a == nil || b == nil || len(a) != len(b) {
		return false
	}
	left := map[string]Lease{}
	for _, l := range a {
		if _, exists := left[l.Address]; exists {
			return false
		}
		left[l.Address] = l
	}
	for _, l := range b {
		if item, ok := left[l.Address]; !ok || item != l {
			return false
		}
		delete(left, l.Address)
	}
	return true
}

// PeerProblem compares the two directly observed projections. No peer
// observation can grant write authority for a redundant configuration.
func (s Snapshot) PeerProblem(now time.Time) string {
	a, peer := s.Network, s.Peer
	if peer == nil && a.HA == nil {
		return ""
	}
	if peer == nil || peer.Source.System != "Kea peer" || peer.Source.Location != s.Scope.Site+"/"+s.Scope.View || !peer.Source.Fresh(now) {
		return "A current, independent Kea peer observation is required."
	}
	b := peer.Network
	if a.HA == nil || b.HA == nil {
		return "A Kea peer did not report its HA configuration."
	}
	if a.HA.Member == "" || b.HA.Member == "" || a.HA.Member == b.HA.Member || a.HA.Partner != b.HA.Member || b.HA.Partner != a.HA.Member || a.HA.Role == b.HA.Role {
		return "The observed Kea members do not form the configured pair."
	}
	for _, status := range []*KeaStatus{a.HA, b.HA} {
		if status.Mode != "hot-standby" || !slices.Contains([]string{"primary", "standby"}, status.Role) || !status.InTouch || status.State != "hot-standby" || status.LastState != "hot-standby" {
			return "The Kea pair is outside normal hot standby."
		}
	}
	if a.DDNS != b.DDNS || a.Prefix != s.Scope.Prefix || a.Prefix != b.Prefix || a.Lifetime != b.Lifetime || a.Renew != b.Renew || a.Rebind != b.Rebind || !slices.Equal(a.Pools, b.Pools) || !slices.Equal(a.Relays, b.Relays) || !slices.Equal(a.Reservations, b.Reservations) || !slices.Equal(a.ReservationDigests, b.ReservationDigests) || Fingerprint(a.Classes) != Fingerprint(b.Classes) || Fingerprint(a.Options) != Fingerprint(b.Options) {
		return "The supported subnet settings or reservations differ between Kea peers."
	}
	if !compareLeases(a.Leases, b.Leases) {
		return "Lease observations differ between Kea peers. Repeat the read after replication."
	}
	return ""
}
