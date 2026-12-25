// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

func TestVerificationEvidence(t *testing.T) {
	now := time.Unix(100000, 0)
	a := Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:07", Owner: "Facilities"}
	p := Plan{ID: "printer-1", Claim: a, Scope: scope}
	c := ClientReport{ID: p.ID, Revision: Fingerprint(p), Device: a.Device, Address: a.Address, DNS: "192.0.2.10", Domain: "lab.test", Forward: a.Address, Reverse: a.Name, Location: "lab/internal", Bound: 99990, Renewed: 99998, Queried: 99999, Lifetime: 30}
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
	s.Network.Leases = []Lease{{a.Address, a.Device, 99997, 100027, 0}}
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
	// Most networks offer two DNS servers. Kea and the client write them differently.
	for _, x := range []struct {
		kea, client string
		ok          bool
	}{
		{"192.0.2.10, 192.0.2.11", "192.0.2.10 192.0.2.11", true},
		{"192.0.2.11,192.0.2.10", "192.0.2.11 192.0.2.10", true},
		{"192.0.2.10, 192.0.2.11", "192.0.2.10", false},
		{"192.0.2.10, 192.0.2.11", "192.0.2.11 192.0.2.10", false},
		{"192.0.2.8, 192.0.2.9", "192.0.2.8 192.0.2.9", false},
		{"192.0.2.10, x", "192.0.2.10 x", false},
		{"", "", false},
	} {
		options, report := s.Network.Options, c
		s.Network.Options = map[string]string{"domain-name": "lab.test", "domain-name-servers": x.kea}
		c.DNS = x.client
		if err := verify(); (err == nil) != x.ok {
			t.Error(x, err)
		}
		s.Network.Options, c = options, report
	}
	// The DHCP domain or search list need not be the zone of the device.
	for _, x := range []struct {
		kea, client string
		ok          bool
	}{{"corp.test", "corp.test", true}, {"Corp.test.", "corp.test", true}, {"lab.test, corp.test", "lab.test corp.test", true}, {"corp.test", "lab.test", false}, {"", "corp.test", false}, {"", "", true}} {
		options, report := s.Network.Options, c
		s.Network.Options = map[string]string{"domain-name": x.kea, "domain-name-servers": "192.0.2.10"}
		c.Domain = x.client
		if err := verify(); (err == nil) != x.ok {
			t.Error(x, err)
		}
		s.Network.Options, c = options, report
	}
	// Records keep the lifetime they were approved with.
	records, approved, report := s.Records, p, c
	p.RecordTTL = 3600
	c.Revision = Fingerprint(p)
	if verify() == nil {
		t.Error("accepted another lifetime")
	}
	s.Records = []Record{records[0], records[1]}
	s.Records[0].TTL, s.Records[1].TTL = 3600, 3600
	if err := verify(); err != nil {
		t.Error(err)
	}
	s.Records, p, c = records, approved, report
	// A device on a real network renews every few hours. An older renewal is
	// fine while Kea still shows this device on this address.
	good, lease := c, s.Network.Leases[0]
	c.Lifetime, c.Bound, c.Renewed, c.Queried = 28800, 79000, 93400, 100000-120
	s.Network.Leases = []Lease{{a.Address, a.Device, 93400, 122200, 0}}
	if err := verify(); err != nil {
		t.Fatal("refused a renewal from two hours ago on an eight hour lease", err)
	}
	s.Network.Leases = []Lease{{a.Address, a.Device, 99900, 128700, 0}}
	if err := verify(); err != nil {
		t.Fatal("refused a client that renewed again after its report", err)
	}
	// Kea 3 answers a renewal after one hour with the seven hours that are left,
	// and its own lease stays as it was.
	s.Network.Leases = []Lease{{a.Address, a.Device, 96280, 96280 + 28800, 0}}
	c.Lifetime, c.Bound, c.Renewed, c.Queried = 25200, 96280, 99880, 99990
	if err := verify(); err != nil {
		t.Fatal("refused a lease that Kea used again", err)
	}
	c.Lifetime = 25300 // It would end later than Kea says.
	if err := verify(); err == nil || !strings.Contains(err.Error(), "disagree about the time") {
		t.Fatal("accepted a lease with another end", err)
	}
	c.Lifetime, c.Bound, c.Renewed, c.Queried = 28800, 79000, 93400, 100000-120
	for why, lease := range map[string]Lease{
		"disagree about the time": {a.Address, a.Device, 90000, 118800, 0}, // older than the report
		"live lease":              {a.Address, "02:00:00:00:00:99", 99900, 128700, 0},
		"live lease differs ":     {a.Address, a.Device, 71000, 99800, 0}, // expired
	} {
		s.Network.Leases = []Lease{lease}
		if err := verify(); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(why)) {
			t.Fatal(why, err)
		}
	}
	s.Network.Leases = []Lease{lease}
	for why, alter := range map[string]func(){
		"121 seconds old":        func() { c.Bound, c.Renewed, c.Queried = 99800, 99870, 99879 },
		"has not renewed":        func() { c.Renewed = 99990 },
		"had run out":            func() { c.Bound, c.Renewed, c.Queried = 99900, 99960, 99990 },
		"out of order":           func() { c.Queried = 100031 },
		"received 192.0.2.77":    func() { c.Address = "192.0.2.77" },
		"another device":         func() { c.Device = "02:00:00:00:00:99" },
		"another change":         func() { c.Revision = "old" },
		"another site":           func() { c.Location = "annex/internal" },
		"this site's DNS server": func() { c.DNS = "192.0.2.9" },
		"forward lookup":         func() { c.Forward = "192.0.2.77" },
		"reverse lookup":         func() { c.Reverse = "other.lab.test." },
		"Kea options differ":     func() { c.Domain = "corp.test" },
		"no lease times":         func() { c.Lifetime = 0 },
	} {
		c = good
		alter()
		if err := verify(); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatal("wanted", why, "got", err)
		}
	}
	c = good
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
