// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

const (
	duid7 = "00:03:00:01:02:00:00:00:00:07"
	rev50 = "0.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
)

var scope6 = Scope{Tenant: "t", Site: "lab", Domain: "office", View: "internal", Prefix: "2001:db8:7::/64", Zone: "lab.test.", Reverse: "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", SubnetID: 17}

func TestIPv6Scope(t *testing.T) {
	if err := scope6.Validate(); err != nil || !scope6.V6() || AddressType("2001:db8::1") != "AAAA" || AddressType("192.0.2.1") != "A" {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Scope){
		"host bits":     func(s *Scope) { s.Prefix = "2001:db8:7::1/64" },
		"other form":    func(s *Scope) { s.Prefix = "2001:0db8:7::/64" },
		"link local":    func(s *Scope) { s.Prefix = "fe80::/64" },
		"mapped":        func(s *Scope) { s.Prefix = "::ffff:192.0.2.0/120" },
		"too large":     func(s *Scope) { s.Prefix, s.Reverse = "2001:db8::/32", "8.b.d.0.1.0.0.2.ip6.arpa." },
		"too small":     func(s *Scope) { s.Prefix = "2001:db8:7::/127" },
		"other reverse": func(s *Scope) { s.Reverse = "0.0.0.0.8.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." },
		"long reverse":  func(s *Scope) { s.Reverse = "0." + s.Reverse },
		"IPv4 reverse":  func(s *Scope) { s.Reverse = "2.0.192.in-addr.arpa." },
		"wrong digit":   func(s *Scope) { s.Reverse = "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.02.ip6.arpa." },
	} {
		s := scope6
		edit(&s)
		if s.Validate() == nil {
			t.Error("accepted", name)
		}
	}
	wide := scope6
	wide.Reverse = "7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." // a /48 reverse zone
	if err := wide.Validate(); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"00:03:00:01:02:00:00:00:00:07": duid7, "00030001020000000007": duid7, "00-03-00-01-02-00-00-00-00-07": duid7, " 00:03:00:01:02:00:00:00:00:07 ": duid7,
		"0:3:0:1": "", "zz:00:01": "", "00:01": "", "00:00:00": "", "": "", strings.Repeat("ab", 131): "", "000300010": ""} {
		if got, err := DUID(in); got != want || (err == nil) != (want != "") {
			t.Error(in, got, err)
		}
	}
	list, err := scope6.CSV(strings.NewReader("address,name,device,owner\n2001:0DB8:7::45,plotter.lab.test,00-03-00-01-02-00-00-00-00-45,Facilities\n"))
	if err != nil || list[0].Address != "2001:db8:7::45" || list[0].Device != "00:03:00:01:02:00:00:00:00:45" {
		t.Fatal(list, err)
	}
	for _, bad := range []string{"192.0.2.45,plotter.lab.test,00:03:00:01:02:00,F", "2001:db8:8::1,plotter.lab.test,00:03:00:01:02:00,F", "2001:db8:7::,plotter.lab.test,00:03:00:01:02:00,F", "2001:db8:7::45%eth0,plotter.lab.test,00:03:00:01:02:00,F"} {
		if _, err := scope6.CSV(strings.NewReader("address,name,device,owner\n" + bad + "\n")); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestPoolRange(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.100 - 192.0.2.149": "192.0.2.100 192.0.2.149", "192.0.2.64/26": "192.0.2.64 192.0.2.127", "2001:db8:7::100/120": "2001:db8:7::100 2001:db8:7::1ff",
		"2001:db8:7::100-2001:db8:7::1ff": "2001:db8:7::100 2001:db8:7::1ff", "192.0.2.1/26": "", "192.0.2.9-192.0.2.1": "", "192.0.2.1-2001:db8::1": "", "x": ""} {
		lo, hi, err := PoolRange(in)
		if got := lo.String() + " " + hi.String(); (err == nil) != (want != "") || err == nil && got != want {
			t.Error(in, got, err)
		}
	}
	// A pool written as a prefix must keep the reservation range out as well.
	if _, _, err := (Range{"192.0.2.70", "192.0.2.80"}).Addresses(scope, []string{"192.0.2.64/26"}); err == nil {
		t.Fatal("the range overlaps a pool")
	}
}

func snapshot6(now time.Time) Snapshot {
	s := Snapshot{Scope: scope6, Plan: []Assignment{{Address: "2001:db8:7::45", Name: "plotter.lab.test.", Device: "00:03:00:01:02:00:00:00:00:45"}},
		Network: DHCP{Prefix: scope6.Prefix, Pools: []string{"2001:db8:7::100/120"}, Leases: []Lease{}},
		Records: []Record{{Type: "SOA", Name: scope6.Zone, Zone: scope6.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: scope6.Reverse, Zone: scope6.Reverse, Values: []string{"serial"}}}}
	for _, src := range []string{"PowerDNS " + scope6.Zone, "PowerDNS " + scope6.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	return s
}

func TestDualStackName(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	r := Range{"2001:db8:7::50", "2001:db8:7::5f"}
	req := Request{"printer-07.lab.test", "00030001020000000007", "Facilities", "print", "2030-01-01"}
	s := snapshot6(now)
	v4 := Record{Zone: "lab.test.", Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.50"}}
	s.Records = append(s.Records, v4)
	p, err := Propose(s, r, nil, req, "dev", "request-1", now)
	if err != nil || p.Claim.Address != "2001:db8:7::50" || p.Claim.Device != duid7 || p.Steps[2].Target != "printer-07.lab.test. AAAA" || p.Steps[3].Target != rev50+" PTR" {
		t.Fatal(p, err)
	}
	// Only the other address type may share the name.
	for _, typ := range []string{"AAAA", "TXT", "CNAME", "HTTPS"} {
		x := s
		x.Records = append(append([]Record{}, s.Records...), Record{Zone: "lab.test.", Name: "printer-07.lab.test.", Type: typ, TTL: 20, Values: []string{"x"}})
		if _, err := Propose(x, r, nil, req, "dev", "request-1", now); err == nil {
			t.Error("shared the name with", typ)
		}
	}
	// The A record may come, change or go while the change is in progress.
	apply := func(s Snapshot, n int) Snapshot {
		if n > 0 {
			s.Network.Reservations = []Assignment{{Address: p.Claim.Address, Device: duid7, Name: "printer-07.lab.test"}}
			s.Network.ReservationDigests = []string{"digest"}
		}
		s.Records = append([]Record{}, s.Records...)
		if n > 1 {
			s.Records = append(s.Records, Record{Zone: "lab.test.", Name: p.Claim.Name, Type: "AAAA", TTL: PublishTTL, Values: []string{p.Claim.Address}})
		}
		if n > 2 {
			s.Records = append(s.Records, Record{Zone: scope6.Reverse, Name: rev50, Type: "PTR", TTL: PublishTTL, Values: []string{p.Claim.Name}})
		}
		return s
	}
	alone := s
	alone.Records = s.Records[:2]
	for _, base := range []Snapshot{s, alone} {
		for n := range 4 {
			if got, err := Progress(p, apply(base, n), r, nil, now); err != nil || got != n {
				t.Fatal(n, got, err)
			}
		}
	}
	extra := apply(s, 3)
	extra.Records = append(extra.Records, Record{Zone: "lab.test.", Name: p.Claim.Name, Type: "TXT", TTL: 20, Values: []string{"x"}})
	if _, err := Progress(p, extra, r, nil, now); err == nil {
		t.Fatal("ignored a foreign record at the name")
	}

	done := apply(s, 3)
	done.Network.Options = map[string]string{"dns-servers": "2001:db8:7::10", "domain-search": "lab.test."}
	done.Network.Leases = []Lease{{Address: p.Claim.Address, Device: duid7, Start: now.Unix() - 5, End: now.Unix() + 55}}
	for _, system := range []string{"authority", "resolver"} {
		for _, q := range [][3]string{{p.Claim.Name, "AAAA", p.Claim.Address}, {rev50, "PTR", p.Claim.Name}} {
			done.Answers = append(done.Answers, Answer{Name: q[0], Type: q[1], Values: []string{q[2]}, Status: "NOERROR", Source: Source{System: system, Location: "lab/internal", Observed: now, Expires: now.Add(time.Minute)}})
		}
	}
	report := ClientReport{ID: p.ID, Revision: Fingerprint(p), Device: duid7, Address: p.Claim.Address, DNS: "2001:db8:7::10", Domain: "lab.test", Forward: p.Claim.Address, Reverse: p.Claim.Name, Location: "lab/internal", Bound: now.Unix() - 20, Renewed: now.Unix() - 5, Queried: now.Unix(), Lifetime: 60}
	if err := Verify(p, report, done, "[2001:db8:7::10]:53", now); err != nil {
		t.Fatal(err)
	}
	if c := p.Check("verified", done, now); !c.Complete || len(c.Drift) != 0 {
		t.Fatal(c)
	}
	mixed := done
	mixed.Answers = append([]Answer{}, done.Answers...)
	mixed.Answers[0].Type = "A"
	if Verify(p, report, mixed, "[2001:db8:7::10]:53", now) == nil {
		t.Fatal("an A answer verified an IPv6 device")
	}
	out, err := Retire(p, done, done.Network, "replaced", 5, now)
	if err != nil || out.Retirement.Forward.Before.Type != "AAAA" {
		t.Fatal(out, err)
	}
	// Withdrawing the AAAA record must not read the remaining A as a leftover.
	gone := s
	gone.Network.SettingsDigest = done.Network.SettingsDigest
	if n, err := out.Removed(gone, now); err != nil || n != 3 {
		t.Fatal(n, err)
	}
}
