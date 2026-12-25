// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPeerProtection(t *testing.T) {
	now := time.Unix(1000, 0)
	a := DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100-192.0.2.120"},
		HA:     &KeaStatus{Member: "first", Partner: "second", Mode: "hot-standby", Role: "primary", State: "hot-standby", LastState: "hot-standby", InTouch: true, Serves: []string{"first"}},
		Leases: []Lease{{Address: "192.0.2.101", Start: 900, End: 1900, Device: "a"}, {Address: "192.0.2.102", Start: 880, End: 1880, Device: "b"}}}
	b := a
	b.HA = &KeaStatus{Member: "second", Partner: "first", Mode: "hot-standby", Role: "standby", State: "hot-standby", LastState: "hot-standby", InTouch: true}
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
		"missing":      func(p *KeaPeer) { p.Network.Leases = p.Network.Leases[1:] },
		"other device": func(p *KeaPeer) { p.Network.Leases[0].Device = "c" },
		"times":        func(p *KeaPeer) { p.Network.Renew = 7 },
		"options":      func(p *KeaPeer) { p.Network.Options = map[string]string{"routers": "192.0.2.1"} },
		"reservation": func(p *KeaPeer) {
			p.Network.Reservations, p.Network.ReservationDigests = []Assignment{{Address: "192.0.2.50", Device: "x"}}, []string{"1"}
		},
		"serves both":  func(p *KeaPeer) { p.Network.HA.Serves = []string{"first"} },
		"another mode": func(p *KeaPeer) { p.Network.HA.Mode = "load-balancing" },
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

// What one server last heard of the other can be a heartbeat old. Only what each
// of them says itself counts.
func TestPairInNormalOperation(t *testing.T) {
	now := time.Unix(1000, 0)
	pair := func(mode, second string) Snapshot {
		a := DHCP{Prefix: scope.Prefix, Leases: []Lease{}, HA: &KeaStatus{Member: "kea1", Partner: "kea2", Mode: mode, Role: "primary", State: mode, LastState: "ready", InTouch: true, Serves: []string{"kea1"}}}
		b := a
		b.HA = &KeaStatus{Member: "kea2", Partner: "kea1", Mode: mode, Role: second, State: mode, LastState: "waiting", InTouch: true}
		if second == "secondary" {
			b.HA.Serves = []string{"kea2"}
		}
		return Snapshot{Scope: scope, Network: a, Peer: &KeaPeer{Source: Source{"Kea peer", "lab/internal", now, now.Add(time.Minute), ""}, Network: b}}
	}
	for mode, second := range map[string]string{"hot-standby": "standby", "load-balancing": "secondary"} {
		if problem := pair(mode, second).PeerProblem(now); problem != "" {
			t.Fatal(mode, problem)
		}
	}
	if pair("passive-backup", "backup").PeerProblem(now) == "" || pair("hot-standby", "secondary").PeerProblem(now) == "" {
		t.Fatal("a pair of an unknown kind passed as normal")
	}
	for name, change := range map[string]func(*Snapshot){
		"kea2 also answers the devices of kea1": func(s *Snapshot) { s.Peer.Network.HA.Serves = []string{"kea1", "kea2"} },
		"No server answers the devices of kea1": func(s *Snapshot) { s.Network.HA.Serves = []string{} },
		"No server answers the devices of kea2": func(s *Snapshot) { s.Peer.Network.HA.Serves = []string{} },
		"kea1 is in the state waiting":          func(s *Snapshot) { s.Network.HA.State = "waiting" },
		"differ between Kea peers: the reservation of 192.0.2.50.": func(s *Snapshot) {
			s.Network.Reservations, s.Network.ReservationDigests = []Assignment{{Address: "192.0.2.50", Device: "x"}}, []string{"1"}
		},
	} {
		s := pair("load-balancing", "secondary")
		if change(&s); !strings.Contains(s.PeerProblem(now), name) {
			t.Fatalf("%q, want %q", s.PeerProblem(now), name)
		}
	}
	// An observation of an earlier version does not say who answers.
	s := pair("hot-standby", "standby")
	if s.Network.HA.Serves = nil; s.PeerProblem(now) != "" {
		t.Fatal(s.PeerProblem(now))
	}
}

// Two reads never happen at the same moment, and each server clears ended leases
// at its own time.
func TestPairOfBusyServers(t *testing.T) {
	const now = 10000
	old := Lease{Address: "192.0.2.101", Device: "a", Start: now - 900, End: now + 900}
	fresh := old
	fresh.Start, fresh.End = now-1, now+1799
	ended := Lease{Address: "192.0.2.102", Device: "b", Start: now - 5000, End: now - 3}
	cleared := ended
	cleared.State = 2
	for name, x := range map[string][2][]Lease{
		"renewed between the reads":      {{old}, {fresh}},
		"new between the reads":          {{}, {fresh}},
		"ended, one has cleared it":      {{ended}, {cleared}},
		"ended, one has removed it":      {{ended}, {}},
		"ended here, renewed over there": {{ended}, {{Address: ended.Address, Device: "b", Start: now - 2, End: now + 3}}},
	} {
		if at := leasesApart(x[0], x[1], now); at != "" {
			t.Errorf("%s: %s counts as a problem", name, at)
		}
		if at := leasesApart(x[1], x[0], now); at != "" {
			t.Errorf("%s, the other way round: %s counts as a problem", name, at)
		}
	}
	other := old
	other.Device = "c"
	declined := old
	declined.State = 1
	for name, x := range map[string][2][]Lease{
		"never replicated":  {{old}, {}},
		"another device":    {{old}, {other}},
		"declined":          {{old}, {declined}},
		"ended only here":   {{ended}, {{Address: ended.Address, Device: "b", Start: now - 5000, End: now + 5}}},
		"nothing was read":  {nil, {old}},
		"one address twice": {{old, other}, {old}},
	} {
		if leasesApart(x[0], x[1], now) == "" || leasesApart(x[1], x[0], now) == "" {
			t.Errorf("%s: not noticed", name)
		}
	}
	// Whoever gives out an address heeds what either server knows.
	s := Snapshot{Network: DHCP{Leases: []Lease{old, ended}}, Peer: &KeaPeer{Network: DHCP{Leases: []Lease{fresh, other}}}}
	if got := s.leases(); !slices.Equal(got, []Lease{fresh, ended, other}) {
		t.Fatal(got)
	}
	if s.Peer = nil; !slices.Equal(s.leases(), []Lease{old, ended}) {
		t.Fatal("the leases of a single server changed")
	}
}

// A change reaches the servers of a pair one after the other. A run can stop at
// any point and must find its way from there.
func TestDeviceOnAPair(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	source := func(system string) Source { return Source{system, "lab/internal", now, now.Add(time.Minute), ""} }
	fresh := func() Snapshot {
		network := DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100-192.0.2.149"}, Leases: []Lease{}, SettingsDigest: "one", ConfigDigest: "kea1 now",
			HA: &KeaStatus{Member: "kea1", Partner: "kea2", Mode: "hot-standby", Role: "primary", State: "hot-standby", InTouch: true, Serves: []string{"kea1"}}}
		second := network
		second.SettingsDigest, second.ConfigDigest = "two", "kea2 now"
		second.HA = &KeaStatus{Member: "kea2", Partner: "kea1", Mode: "hot-standby", Role: "standby", State: "hot-standby", InTouch: true}
		return Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "02:00:00:00:00:45"}},
			Network: network, Peer: &KeaPeer{Source: source("Kea peer"), Network: second, Updates: true},
			Sources: []Source{source("PowerDNS " + scope.Zone), source("PowerDNS " + scope.Reverse), source("Kea subnet"), source("Kea leases")},
			Records: []Record{{Name: scope.Zone, Zone: scope.Zone, Type: "SOA", Values: []string{"1"}}, {Name: scope.Reverse, Zone: scope.Reverse, Type: "SOA", Values: []string{"1"}}}}
	}
	area, req := Range{"192.0.2.50", "192.0.2.59"}, Request{"printer.lab.test", "02:00:00:00:00:07", "site", "device", "2030-01-01"}
	s := fresh()
	p, err := Propose(s, area, nil, req, "dev", "printer-1", now)
	if err != nil || p.Steps[1].After != "192.0.2.50 printer.lab.test at kea1 and kea2" {
		t.Fatal(p.Steps, err)
	}
	s.Peer.Updates = false
	if _, err := Propose(s, area, nil, req, "dev", "printer-1", now); !errors.Is(err, ErrReadOnlyPair) {
		t.Fatal("a pair without a grant accepted a request", err)
	}
	// An address that only one server knows is taken as well.
	s = fresh()
	s.Peer.Network.Leases = []Lease{{Address: "192.0.2.50", Device: "02:00:00:00:00:99", Start: now.Unix() - 5, End: now.Unix() + 600}}
	if next, err := Propose(s, area, nil, req, "dev", "printer-1", now); err != nil || next.Claim.Address != "192.0.2.51" {
		t.Fatal(next.Claim, err)
	}
	s = fresh()
	s.Peer.Network.Restricts = []string{"Kea drops the clients of class DROP"}
	if _, err := Propose(s, area, nil, req, "dev", "printer-1", now); err == nil {
		t.Fatal("a restriction at the second server was ignored")
	}

	s = fresh()
	reserve := func(d *DHCP) { d.Reservations, d.ReservationDigests = []Assignment{p.Claim}, []string{"entry"} }
	progress := func(want int, server string) {
		t.Helper()
		n, err := Progress(p, s, area, nil, now)
		if want < 0 {
			if err == nil {
				t.Fatal("accepted a foreign change")
			}
			return
		}
		if turn := s.Turn(Reserved(p.Claim)); err != nil || n != want || server != "" && turn.Server != server {
			t.Fatalf("progress %d at %s, want %d at %s: %v", n, turn.Server, want, server, err)
		}
	}
	progress(0, "kea2")
	if turn := s.Turn(Reserved(p.Claim)); !turn.Peer || turn.Digest != "kea2 now" {
		t.Fatal(turn)
	}
	reserve(&s.Peer.Network)
	if s.Complete(now) || !strings.Contains(s.PeerProblem(now), "the reservation of 192.0.2.50") {
		t.Fatal("others see a pair that differs as whole", s.PeerProblem(now))
	}
	progress(0, "kea1")
	// The second server already answers for the first one, and the device has come.
	lease := Lease{Address: p.Claim.Address, Device: p.Claim.Device, Start: now.Unix() - 2, End: now.Unix() + 600}
	s.Network.Leases, s.Peer.Network.Leases = []Lease{lease}, []Lease{lease}
	progress(0, "kea1")
	a := Record{Name: p.Claim.Name, Zone: scope.Zone, Type: "A", Values: []string{p.Claim.Address}, TTL: 20}
	s.Records = append(s.Records, a)
	progress(-1, "")
	reserve(&s.Network)
	progress(2, "")
	s.Peer.Network.SettingsDigest = "changed"
	progress(-1, "")
	s.Peer.Network.SettingsDigest = "two"
	s.Peer.Network.Pools = []string{"192.0.2.100-192.0.2.200"}
	progress(-1, "")
	s.Peer.Network.Pools = s.Network.Pools
	s.Records = append(s.Records, Record{Name: "50." + scope.Reverse, Zone: scope.Reverse, Type: "PTR", Values: []string{p.Claim.Name}, TTL: 20})
	progress(3, "")

	out, err := Retire(p, s, s.Network, "gone", 60, now)
	if err != nil {
		t.Fatal(err)
	}
	removed := func(want int) {
		t.Helper()
		if n, err := out.Removed(s, now); want < 0 && err == nil || want >= 0 && (err != nil || n != want) {
			t.Fatalf("removed %d, want %d: %v", n, want, err)
		}
	}
	removed(0)
	s.Records = s.Records[:2]
	removed(2)
	free := func(d *DHCP) { d.Reservations, d.ReservationDigests = nil, nil }
	free(&s.Peer.Network)
	if removed(2); s.Turn(Unreserved(p.Claim)).Server != "kea1" {
		t.Fatal("the removal does not go on at the first server")
	}
	s.Peer.Network.Reservations, s.Peer.Network.ReservationDigests = []Assignment{p.Claim}, []string{"another entry"}
	removed(-1)
	free(&s.Peer.Network)
	free(&s.Network)
	removed(3)
	// One server alone still knows the lease, so the address stays on hold.
	s.Network.Leases = []Lease{}
	if hold, ready := out.UpdateHold(Hold{}, s, now); ready || hold.LeaseUntil != lease.End {
		t.Fatal(hold, ready)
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
