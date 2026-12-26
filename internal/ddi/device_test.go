// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExplainDevice(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	at := func(minutes int) int64 { return now.Add(time.Duration(minutes) * time.Minute).Unix() }
	const guest, printer, phone = "02:00:00:00:00:99", "02:00:00:00:00:07", "02:00:00:00:00:12"
	base := func() DeviceLook {
		r := recordRules(set("41.2.0.192.in-addr.arpa.", "PTR", 60, "guest.lab.test."))
		return DeviceLook{Scope: r.Scope, Records: r.Records, Saved: now.Add(-time.Hour),
			Job: &Plan{ID: "printer-07-001", Requester: "anna", Reason: "Lobby", Claim: Assignment{Address: "192.0.2.50", Device: printer}},
			Changes: []RecordChange{{ID: "dhcp-01", State: "verified", Requester: "carl", Approver: "ben", Reason: "More room", Published: func() *time.Time { x := now.Add(-time.Hour); return &x }(),
				Sets: []SetChange{{Zone: DHCPZone, Name: "pool.dhcp.", Type: DHCPType, After: &SetState{}}, {Zone: DHCPZone, Name: "routers.dhcp.", Type: DHCPType, After: &SetState{}}}}},
			Given: Given{General: map[string]string{"lease-time": "3600", "renew-time": "1800", "rebind-time": "3000"},
				Network: DHCP{Prefix: "192.0.2.0/24", Lifetime: 3600, Renew: 900, Rebind: 3000, Pools: []string{"192.0.2.100-192.0.2.149"}, Relays: []string{"192.0.2.1"},
					Reservations: []Assignment{{Address: "192.0.2.50", Device: printer, Name: "printer-07"}, {Address: "192.0.2.60", Device: phone}, {Address: "192.0.2.61", Device: OtherIdentifier, Name: "door"}},
					Leases: []Lease{{Address: "192.0.2.50", Device: printer, Start: at(-120), End: at(30)}, {Address: "192.0.2.101", Device: guest, Start: at(-10), End: at(50)}, {Address: "192.0.2.99", Device: "02:00:00:00:00:98", Start: at(-10), End: at(50)},
						{Address: "192.0.2.102", Device: "02:00:00:00:00:97", Start: at(-90), End: at(-30)}, {Address: "192.0.2.103", Device: "02:00:00:00:00:96", Start: at(-90), End: at(-30), State: 1}, {Address: "192.0.2.104", Device: phone, Start: at(-1), End: at(5)}}},
				Levels: []DHCPLevel{{Kind: "reservation", Name: "192.0.2.50", Options: []DHCPOption{{Name: "boot-file-name", Data: "p.img"}}}, {Kind: "pool", Name: "192.0.2.100-192.0.2.149", Options: []DHCPOption{{Name: "ntp-servers", Data: "192.0.2.5"}}},
					{Kind: "subnet", Options: []DHCPOption{{Name: "routers", Data: "192.0.2.1"}, {Name: "ntp-servers", Data: "192.0.2.6"}, {Name: "log-servers", Data: "192.0.2.7", Classes: []string{"lab"}}, {Name: "option-222", Data: "0102", Note: "it has only a number"}, {Name: "nis-domain", Data: "x", Never: true}}},
					{Kind: "class", Name: "phones", Options: []DHCPOption{{Name: "routers", Data: "192.0.2.2"}, {Name: "domain-name", Data: "phones.test"}, {Name: "tftp-server-name", Data: `http://t/?a=1\,2`}}}, {Kind: "general", Options: []DHCPOption{{Name: "domain-name", Data: "lab.test"}, {Name: "log-servers", Data: "192.0.2.8"}}}}}}
	}
	for name, tc := range map[string]struct {
		asked, result string
		look          func(*DeviceLook)
		steps         []string
	}{
		"reserved":       {"02-00-00-00-00-07", "02:00:00:00:00:07 has 192.0.2.50 until 2026-12-25T08:30:00Z. The address is reserved for it.", nil, []string{"through the relay 192.0.2.1", "anna asked for it with printer-07-001: Lobby.", "boot-file-name: p.img, from the reservation.", "ntp-servers: 192.0.2.6, from the subnet.", "dhcp-01 changed the DHCP settings at 2026-12-25T07:00:00Z, after that.", "Names that lead to 192.0.2.50: printer-07.lab.test."}},
		"by its name":    {"printer-07", "02:00:00:00:00:07 has 192.0.2.50 until", nil, nil},
		"by its address": {"192.0.2.50", "02:00:00:00:00:07 has 192.0.2.50 until", nil, nil},
		"guest":          {guest, "has 192.0.2.101 until 2026-12-25T08:50:00Z. No address is reserved for it, so it got a free one of the pool 192.0.2.100-192.0.2.149.", nil, []string{"192.0.2.101 belongs to the pool 192.0.2.100-192.0.2.149, from which any device can get an address. carl asked for it and ben approved it: More room.", "for 60 minutes", "The configured renewal timer is 15 minutes. This comes from the subnet.", "The configured lease duration is 60 minutes. This comes from the general settings.", "ntp-servers: 192.0.2.5, from the pool 192.0.2.100-192.0.2.149.", "routers: 192.0.2.1, from the subnet. carl asked for it", "domain-name: lab.test, from the general settings. A class can decide instead. phones gets phones.test.", "log-servers: 192.0.2.8, from the general settings. A class can decide instead. lab gets 192.0.2.7.", "tftp-server-name: A class can decide instead. phones gets http://t/?a=1,2.", "option-222: 0102, from the subnet (it has only a number).", "nis-domain: the DHCP server is told never to send it."}},
		"early renewal keeps the old expiry": {guest, "until 2026-12-25T08:00:23Z", func(l *DeviceLook) {
			d := &l.Given.Network
			d.Lifetime, d.Renew, d.Rebind = 30, 8, 20
			d.Leases[1].Start, d.Leases[1].End = now.Unix()-7, now.Unix()+23
		}, []string{"The server recorded this lease at 2026-12-25T07:59:53Z for 30 seconds.",
			"The configured lease duration is 30 seconds.", "An early renewal can keep the same expiry.",
			"The configured renewal timer is 8 seconds.", "The configured rebinding timer is 20 seconds."}},
		"left the pools":   {"02:00:00:00:00:98", "has 192.0.2.99 until 2026-12-25T08:50:00Z. No pool holds this address any more, so it gets another one when it renews.", nil, nil},
		"moves home":       {phone, "still has 192.0.2.104 until 2026-12-25T08:05:00Z. It moves to 192.0.2.60, which is reserved for it, when it renews.", nil, []string{"The reservation was not made by an open change here."}},
		"gone":             {"02:00:00:00:00:97", "has no address in this subnet, and none is reserved for it. When it asks, it gets a free one of a pool.", nil, []string{"The last lease was for 192.0.2.102 and ended at 2026-12-25T07:30:00Z.", "The pools of the subnet are 192.0.2.100-192.0.2.149. carl asked"}},
		"declined":         {"02:00:00:00:00:96", "none is reserved for it", nil, []string{"Somebody already used 192.0.2.103"}},
		"off":              {"192.0.2.50", "02:00:00:00:00:07 has no address now. When it asks, it gets 192.0.2.50, which is reserved for it.", func(l *DeviceLook) { l.Given.Network.Leases = nil }, []string{"The DHCP server knows no lease."}},
		"no pool":          {"02:00:00:00:00:97", "and it gets none", func(l *DeviceLook) { l.Given.Network.Pools = nil }, []string{"The subnet has no pool."}},
		"free address":     {"192.0.2.120", "No device has 192.0.2.120 now, and it is reserved for none.", nil, []string{"192.0.2.120 belongs to the pool"}},
		"outside a pool":   {"192.0.2.200", "No device has 192.0.2.200 now", nil, []string{"192.0.2.200 belongs to no pool, so no device gets it without a reservation."}},
		"another identity": {"door", "No device has 192.0.2.61 now", nil, nil},
		"another network":  {"198.51.100.7", "198.51.100.7 is not in 192.0.2.0/24, the subnet of this site.", nil, nil},
		"by a DNS name":    {"mail.lab.test", "No device has 192.0.2.25 now", nil, []string{"Names that lead to 192.0.2.25: mail.lab.test."}},
		"zones silent":     {guest, "has 192.0.2.101", func(l *DeviceLook) { l.Records, l.Unread = nil, "PowerDNS unavailable." }, []string{"The zones could not be read. PowerDNS unavailable."}},
		"limits": {guest, "has 192.0.2.101", func(l *DeviceLook) {
			l.Given.Network.Shared, l.Given.Network.Restricts, l.Given.Levels = "floor", []string{"Kea drops the clients of class DROP"}, nil
		}, []string{"belongs to the shared network floor", "Kea drops the clients of class DROP.", "gives no options"}},
		"options without an address": {"02:00:00:00:00:97", "has no address in this subnet", func(l *DeviceLook) {
			l.Given.Levels = append([]DHCPLevel{{Kind: "reservation", Device: "02:00:00:00:00:97", Options: []DHCPOption{{Name: "log-servers", Data: "192.0.2.77"}}},
				{Kind: "reservation", Device: "02:00:00:00:00:aa", Options: []DHCPOption{{Name: "boot-file-name", Data: "secret-of-another-device"}}}}, l.Given.Levels...)
		}, []string{"log-servers: 192.0.2.77, from the reservation."}},
		"never for a class": {guest, "has 192.0.2.101", func(l *DeviceLook) {
			l.Given.Levels = append(l.Given.Levels, DHCPLevel{Kind: "class", Name: "printers", Options: []DHCPOption{{Name: "ntp-servers", Never: true}}})
		}, []string{"ntp-servers: 192.0.2.5, from the pool 192.0.2.100-192.0.2.149."}},
		"plan disagrees": {printer, "has 192.0.2.50 until", func(l *DeviceLook) {
			l.Plan = []Assignment{{Address: "192.0.2.7", Name: "other.lab.test.", Device: "02:00:00:00:00:aa"}, {Address: "192.0.2.45", Name: "printer-07.lab.test.", Device: printer, Owner: "Facilities"}}
		}, []string{"The address plan that was saved at 2026-12-25T07:00:00Z has 192.0.2.45 for it, so the plan and the DHCP server disagree. Decide with the owner which one is right. Its owner there is Facilities."}},
		"plan agrees": {printer, "has 192.0.2.50 until", func(l *DeviceLook) { l.Plan = []Assignment{{Address: "192.0.2.50", Device: printer}} }, []string{"The address plan that was saved at 2026-12-25T07:00:00Z has the same address for it."}},
		"plan has another device": {phone, "It moves to 192.0.2.60", func(l *DeviceLook) {
			l.Plan = []Assignment{{Address: "192.0.2.60", Name: "door.lab.test.", Device: "02:00:00:00:00:aa"}}
		}, []string{"The address plan that was saved at 2026-12-25T07:00:00Z has 192.0.2.60 for another device, door.lab.test. 02:00:00:00:00:aa."}},
		"a zone is silent": {guest, "has 192.0.2.101", func(l *DeviceLook) { l.Partly = "example.com." }, []string{"More names can stand in example.com., which cannot be read now."}},
	} {
		l := base()
		if tc.look != nil {
			tc.look(&l)
		}
		out, err := l.Explain(tc.asked, now)
		if err != nil || !strings.Contains(out.Result, tc.result) {
			t.Errorf("%s: %q, want %q %v", name, out.Result, tc.result, err)
		}
		for _, want := range tc.steps {
			if !slices.ContainsFunc(out.Steps, func(s ExplainStep) bool { return strings.Contains(s.Text+" ", want) }) {
				t.Errorf("%s: no step %q in %+v", name, want, out.Steps)
			}
		}
		if slices.ContainsFunc(out.Steps, func(s ExplainStep) bool { return strings.Contains(s.Text, "secret-of-another-device") }) {
			t.Error(name, "shows what another device gets")
		}
		if name == "guest" && slices.ContainsFunc(out.Steps, func(s ExplainStep) bool {
			return strings.Contains(s.Text, "192.0.2.2") && !strings.Contains(s.Text, "192.0.2.2/")
		}) {
			t.Error("a class wins over the subnet", out.Steps)
		}
	}
	// A name of six digits from 0 to f could be an identifier for DHCPv6 as well.
	six := base()
	six.Scope.Prefix, six.Scope.Reverse = "2001:db8:7::/64", "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	six.Records = []Record{set("facade.lab.test.", "AAAA", 60, "2001:db8:7::9")}
	if device, at, err := six.Find("facade"); err != nil || device != "" || at != "2001:db8:7::9" {
		t.Error(device, at, err)
	}
	if device, _, err := six.Find("00030001020000000007"); err != nil || device != "00:03:00:01:02:00:00:00:00:07" {
		t.Error(device, err)
	}
	for _, unknown := range []string{"nobody.lab.test", "a b", ""} {
		if out, err := base().Explain(unknown, now); err == nil {
			t.Error(unknown, out)
		}
	}
}
