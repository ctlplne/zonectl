package ddi

import (
	"testing"
	"time"
)

func TestVerificationEvidence(t *testing.T) {
	now := time.Unix(1000, 0)
	a := Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:07", Owner: "Facilities"}
	p := Plan{ID: "printer-1", Claim: a, Scope: scope}
	c := ClientReport{ID: p.ID, Revision: Fingerprint(p), Device: a.Device, Address: a.Address, DNS: "192.0.2.10", Domain: "lab.test", Forward: a.Address, Reverse: a.Name, Location: "lab/internal", Bound: 990, Renewed: 998, Queried: 999, Lifetime: 30}
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Reservations: []Assignment{a}, ReservationDigests: []string{"reservation"}, Options: map[string]string{"domain-name": "lab.test", "domain-name-servers": "192.0.2.10"}}}
	for _, name := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{name, c.Location, now, now.Add(time.Second), ""})
	}
	s.Records = []Record{{Zone: scope.Zone, Name: a.Name, Type: "A", TTL: PublishTTL, Values: []string{a.Address}}, {Zone: scope.Reverse, Name: "50.2.0.192.in-addr.arpa.", Type: "PTR", TTL: PublishTTL, Values: []string{a.Name}}}
	for _, system := range []string{"resolver", "authority"} {
		src := Source{system, c.Location, now, now.Add(time.Second), ""}

		s.Answers = append(s.Answers, Answer{Name: a.Name, Type: "A", Values: []string{a.Address}, Source: src, Status: "NOERROR"}, Answer{Name: "50.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{a.Name}, Source: src, Status: "NOERROR"})
	}
	verify := func() error { return Verify(p, c, s, "192.0.2.10:53", now) }
	if verify() == nil {
		t.Fatal("reservation alone passed")
	}
	s.Network.Leases = []Lease{{a.Address, a.Device, 997, 1027, 0}}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		alter func()
	}{
		{"new dynamic writer", func() { s.Network.DDNS = true }},
		{"missing lease source", func() { s.Sources[3] = s.Sources[2] }},
		{"wrong site", func() { s.Sources[3].Location = "other/internal" }},
		{"reservation conflict", func() {
			s.Network.Reservations = append(s.Network.Reservations, a)
			s.Network.ReservationDigests = append(s.Network.ReservationDigests, "other")
		}},
		{"duplicate lease", func() { s.Network.Leases = append(s.Network.Leases, s.Network.Leases[0]) }},
		{"provider changed", func() { s.Records[0].Values = []string{"192.0.2.77"} }},
		{"provider missing", func() { s.Records = nil }},
		{"different DNS option", func() { s.Network.Options["domain-name-servers"] = "192.0.2.9" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			orig := s
			s.Sources = append([]Source{}, s.Sources...)
			s.Records = append([]Record{}, s.Records...)
			s.Network.Options = map[string]string{"domain-name": "lab.test", "domain-name-servers": "192.0.2.10"}
			test.alter()
			if verify() == nil {
				t.Error("verified with incomplete or conflicting evidence")
			}
			s = orig
		})
	}
	c.Renewed = 990
	if verify() == nil {
		t.Fatal("no renewal")
	}
	c.Renewed = 998
	s.Answers[0].Source.Problem = "offline"
	if verify() == nil {
		t.Fatal("resolver offline")
	}
	s.Answers[0].Source.Problem = ""
	s.Answers[0] = s.Answers[2]
	if verify() == nil {
		t.Fatal("duplicated authority passed")
	}
}
