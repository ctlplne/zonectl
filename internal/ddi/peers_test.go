// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

func TestPeerProtection(t *testing.T) {
	now := time.Unix(100, 0)
	a := DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100-192.0.2.120"},
		HA:     &KeaStatus{"first", "second", "hot-standby", "primary", "hot-standby", "hot-standby", true},
		Leases: []Lease{{Address: "192.0.2.101", Start: 90, End: 110, Device: "a"}, {Address: "192.0.2.102", Start: 88, End: 108, Device: "b"}}}
	b := a
	b.HA = &KeaStatus{"second", "first", "hot-standby", "standby", "hot-standby", "hot-standby", true}
	b.Leases = []Lease{a.Leases[1], a.Leases[0]}
	s := Snapshot{Scope: scope, Network: a}
	if s.PeerProblem(now) == "" {
		t.Fatal("single server declared sufficient")
	}
	s.Peer = &KeaPeer{Source: Source{"Kea peer", "lab/internal", now, now.Add(time.Minute), ""}, Network: b}
	if problem := s.PeerProblem(now); problem != "" {
		t.Fatal(problem)
	}
	for name, change := range map[string]func(*KeaPeer){
		"update owner": func(p *KeaPeer) { p.Network.DDNS = true },
		"observer":     func(p *KeaPeer) { p.Source.Problem = "offline" },
		"stale":        func(p *KeaPeer) { p.Source.Expires = now },
		"same role":    func(p *KeaPeer) { p.Network.HA.Role = "primary" },
		"wrong member": func(p *KeaPeer) { p.Network.HA.Member = "other" },
		"partner-down": func(p *KeaPeer) { p.Network.HA.State = "partner-down" },
		"heartbeat":    func(p *KeaPeer) { p.Network.HA.InTouch = false },
		"pool":         func(p *KeaPeer) { p.Network.Pools = nil },
		"declined":     func(p *KeaPeer) { p.Network.Leases[0].State = 1 },
		"expiry":       func(p *KeaPeer) { p.Network.Leases[1].End++ },
		"absent":       func(p *KeaPeer) { p.Network.Leases = nil },
		"duplicate":    func(p *KeaPeer) { p.Network.Leases[0] = p.Network.Leases[1] },
	} {
		t.Run(name, func(t *testing.T) {
			peer := *s.Peer
			status := *b.HA
			peer.Network.HA = &status
			peer.Network.Leases = append([]Lease{}, b.Leases...)
			change(&peer)
			x := s
			x.Peer = &peer
			if x.PeerProblem(now) == "" {
				t.Fatal("inconsistent readback accepted")
			}
		})
	}
}

func TestDeclineKnownOnlyToThePeer(t *testing.T) {
	now := time.Unix(100, 0)
	bad := Lease{Address: "192.0.2.46", Device: "a", Start: 90, End: 86490, State: 1}
	count := func(s Snapshot) (out []string) {
		for _, f := range s.Findings(now) {
			if f.Address == bad.Address {
				out = append(out, f.Source)
			}
		}
		return
	}
	s := Snapshot{Scope: scope, Peer: &KeaPeer{Network: DHCP{Leases: []Lease{bad}}}}
	if got := count(s); len(got) != 1 || got[0] != "Kea peer" {
		t.Fatal("a decline during the primary's outage is not shown", got)
	}
	s.Network.Leases = []Lease{bad}
	if got := count(s); len(got) != 1 || got[0] != "Kea leases" {
		t.Fatal("one decline must be reported once", got)
	}
}
