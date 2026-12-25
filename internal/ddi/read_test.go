// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

// Real sources answer one after another. A saved read must be judged when its
// last source answered, or the later ones seem to come from the future.
func TestSavedReadIsJudgedAtItsLastSource(t *testing.T) {
	start := time.Date(2026, 12, 24, 7, 4, 46, 0, time.UTC)
	scope := Scope{Site: "bench", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}
	build := func(step time.Duration) Snapshot {
		n := time.Duration(0)
		src := func(system string) Source {
			at := start.Add(n * step)
			n++
			return Source{System: system, Location: "bench/internal", Observed: at, Expires: at.Add(30 * time.Second)}
		}
		s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
		s.Sources = []Source{src("PowerDNS " + scope.Zone), src("PowerDNS " + scope.Reverse), src("Kea subnet"), src("Kea leases")}
		s.Answers = []Answer{{Source: src("resolver")}}
		return s
	}
	s := build(5 * time.Millisecond)
	if at := s.Read(); !at.Equal(s.Answers[0].Source.Observed) || !s.Complete(at) {
		t.Fatal("a good read was judged incomplete", at)
	}
	for _, f := range s.Findings(s.Read()) {
		if f.Problem == "Unavailable or expired. " {
			t.Fatal("a good source was reported as unavailable", f)
		}
	}
	if s.Complete(s.Sources[0].Observed) {
		t.Fatal("the test no longer shows the problem")
	}
	if s := build(8 * time.Second); s.Complete(s.Read()) {
		t.Fatal("a read outlived its first source and still counted as complete")
	}
	s.IPAM = &IPAM{Source: Source{Observed: start.Add(time.Second)}}
	s.Peer = &KeaPeer{Source: Source{Observed: start.Add(2 * time.Second)}}
	s.Replication = &Replication{Source: Source{Observed: start.Add(3 * time.Second)}}
	if !s.Read().Equal(start.Add(3 * time.Second)) {
		t.Fatal("a source type is not considered", s.Read())
	}
	if !(Snapshot{}).Read().IsZero() {
		t.Fatal("an empty snapshot has a time")
	}
}
