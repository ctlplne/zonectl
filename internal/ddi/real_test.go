// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

func TestDeviceAlreadyOnlineGetsAFixedAddress(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "192.0.2.45", Device: "other"}}, Network: DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}},
		Records: []Record{{Type: "SOA", Name: scope.Zone, Zone: scope.Zone, Values: []string{"serial"}}, {Type: "SOA", Name: scope.Reverse, Zone: scope.Reverse, Values: []string{"serial"}}}}
	for _, src := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, Source{src, "lab/internal", now, now.Add(time.Minute), ""})
	}
	req := Request{"printer-07.lab.test", "02:00:00:00:00:07", "facilities", "print", "2027-01-01"}
	r := Range{"192.0.2.50", "192.0.2.59"}
	old := Lease{Address: "192.0.2.101", Device: req.Device, Start: now.Unix() - 60, End: now.Unix() + 3600}
	s.Network.Leases = []Lease{old}
	p, err := Propose(s, r, nil, req, "dev", "request-1", now)
	if err != nil || p.Claim.Address != "192.0.2.50" {
		t.Fatal(p.Claim, err)
	}
	// It renews, moves or goes away while the change is carried out.
	for _, leases := range [][]Lease{{}, {{Address: old.Address, Device: old.Device, Start: old.Start + 90, End: old.End + 90}}} {
		s.Network.Leases = leases
		if err := p.Revalidate(s, r, nil, now); err != nil {
			t.Fatal("the device's own lease stopped its change", err)
		}
	}
	s.Network.Leases = []Lease{{Address: "192.0.2.50", Device: "02:00:00:00:00:08", End: old.End}}
	if p.Revalidate(s, r, nil, now) == nil {
		t.Fatal("ignored another device on the claimed address")
	}
	s.Network.Leases = []Lease{{Address: old.Address, Device: old.Device, End: old.End, State: 1}}
	if _, err := Propose(s, r, nil, req, "dev", "request-2", now); err == nil {
		t.Fatal("a device that declined an address needs attention first")
	}
}

func TestReportsInOtherNotations(t *testing.T) {
	now := time.Unix(100000, 0)
	p := Plan{ID: "printer-1", Scope: scope, Claim: Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:ab"}}
	good := ClientReport{ID: p.ID, Revision: Fingerprint(p), Device: p.Claim.Device, Address: p.Claim.Address, DNS: "192.0.2.10", Forward: p.Claim.Address, Reverse: p.Claim.Name, Location: "lab/internal", Bound: 99900, Renewed: 99990, Queried: 99995, Lifetime: 30}
	for name, edit := range map[string]func(*ClientReport){
		"Windows MAC":          func(c *ClientReport) { c.Device = "02-00-00-00-00-AB" },
		"name without dot":     func(c *ClientReport) { c.Reverse = "Printer.Lab.Test" },
		"clock 20 s fast":      func(c *ClientReport) { c.Queried, c.Renewed = 100020, 100015 },
		"space round address ": func(c *ClientReport) { c.Forward = " 192.0.2.50" },
	} {
		c := good
		edit(&c)
		if err := c.check(p, "192.0.2.10:53", now); err != nil {
			t.Error(name, err)
		}
	}
	six := Plan{ID: "printer-2", Scope: scope6, Claim: Assignment{Address: "2001:db8:7::50", Name: "printer.lab.test.", Device: duid7}}
	c := good
	c.ID, c.Revision, c.Device = six.ID, Fingerprint(six), strings.ToUpper(duid7)
	c.Address, c.Forward, c.DNS = "2001:0DB8:0007:0:0:0:0:50", "2001:db8:7:0::50", "2001:db8:7::10"
	if err := c.check(six, "[2001:db8:7::10]:53", now); err != nil {
		t.Error(err)
	}
	late := good
	late.Queried, late.Renewed = 100090, 100080
	if err := late.check(p, "192.0.2.10:53", now); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Error("a clock that is 90 seconds fast must be named", err)
	}
}

func TestLeaseWithoutEndCanBeReleasedAfterDeletion(t *testing.T) {
	now := time.Now()
	p := Plan{ID: "printer-1", Scope: scope, Claim: Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:07"}, Retirement: &Retirement{HoldSeconds: 5}}
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{{Address: "192.0.2.50", Device: p.Claim.Device, Start: now.Unix() - 60, End: now.Unix() - 60 + 4294967295}}}}
	h, ready := p.UpdateHold(Hold{}, s, now)
	if ready || !strings.Contains(strings.Join(h.Reasons, " "), "lease4-del") {
		t.Fatal(h.Reasons)
	}
	if h.HoldUntil > now.Add(time.Hour).Unix() {
		t.Fatal("the address stays on hold until", time.Unix(h.HoldUntil, 0))
	}
	s.Network.Leases = []Lease{{Address: "192.0.2.50", Device: p.Claim.Device, Start: now.Unix() - 9000, End: now.Unix() - 5400}}
	if h, _ = p.UpdateHold(Hold{}, s, now); !strings.Contains(strings.Join(h.Reasons, " "), "has not reclaimed it") {
		t.Fatal(h.Reasons)
	}
}
