// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

func TestDeviceCheck(t *testing.T) {
	now := time.Unix(100000, 0)
	a := Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:07"}
	p := Plan{ID: "printer-01", Claim: a, Scope: scope}
	build := func() Snapshot {
		s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Reservations: []Assignment{{Address: a.Address, Device: a.Device, Name: "printer.lab.test"}, {Address: "192.0.2.9", Device: "other"}}, Leases: []Lease{}}}
		for _, name := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
			s.Sources = append(s.Sources, Source{name, "lab/internal", now, now.Add(time.Minute), ""})
		}
		s.Records = []Record{{Zone: scope.Zone, Name: a.Name, Type: "A", TTL: PublishTTL, Values: []string{a.Address}}, {Zone: scope.Reverse, Name: "50.2.0.192.in-addr.arpa.", Type: "PTR", TTL: PublishTTL, Values: []string{a.Name}}}
		for _, system := range []string{"authority", "resolver"} {
			src := Source{system, "lab/internal", now, now.Add(time.Minute), ""}
			s.Answers = append(s.Answers, Answer{Name: a.Name, Type: "A", Values: []string{a.Address}, Source: src, Status: "NOERROR"}, Answer{Name: "50.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{a.Name}, Source: src, Status: "NOERROR"})
		}
		return s
	}
	if c := p.Check("verified", build(), now); !c.Complete || !c.Expected || len(c.Drift) != 0 {
		t.Fatal(c)
	}
	for want, edit := range map[string]func(*Snapshot){
		"A is 192.0.2.77":             func(s *Snapshot) { s.Records[0].Values = []string{"192.0.2.77"} },
		"A record is missing":         func(s *Snapshot) { s.Records = s.Records[1:] },
		"PTR record is missing":       func(s *Snapshot) { s.Records = s.Records[:1] },
		"TTL of the A":                func(s *Snapshot) { s.Records[0].TTL = 300 },
		"also has a TXT":              func(s *Snapshot) { s.Records = append(s.Records, Record{Name: a.Name, Type: "TXT"}) },
		"reservation is missing":      func(s *Snapshot) { s.Network.Reservations = s.Network.Reservations[1:] },
		"Kea reserves 192.0.2.60":     func(s *Snapshot) { s.Network.Reservations[0].Address = "192.0.2.60" },
		"resolver answers 192.0.2.77": func(s *Snapshot) { s.Answers[2].Values = []string{"192.0.2.77"} },
		"authority answers NXDOMAIN":  func(s *Snapshot) { s.Answers[0].Values, s.Answers[0].Status = nil, "NXDOMAIN" },
	} {
		s := build()
		edit(&s)
		if c := p.Check("verified", s, now); !strings.Contains(strings.Join(c.Drift, "; "), want) {
			t.Fatal(want, c.Drift)
		}
	}
	s := build()
	s.Records, s.Sources[0].Problem = nil, "offline"
	if c := p.Check("verified", s, now); c.Complete || len(c.Drift) != 0 {
		t.Fatal("reported drift from a missing source", c)
	}
	if c := p.Check("publishing-A", build(), now); c.Expected || len(c.Drift) != 0 {
		t.Fatal("judged a change in progress", c)
	}
}
