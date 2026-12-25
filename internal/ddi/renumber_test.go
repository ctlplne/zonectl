// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// moving is a site with a plotter, a printer that zonectl manages and a laptop
// that only has a lease, and the empty network it should move to.
func moving(now time.Time) RenumberInput {
	old := Scope{Tenant: "t", Site: "berlin", Domain: "corp", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	next := old
	next.Site, next.Prefix, next.Reverse, next.SubnetID = "berlin-new", "198.18.96.0/24", "96.18.198.in-addr.arpa.", 10
	end := now.Add(time.Hour).Unix()
	rec := func(zone, name, typ string, ttl uint32, values ...string) Record {
		return Record{Zone: zone, Name: name, Type: typ, TTL: ttl, Values: values, ManagedType: true}
	}
	return RenumberInput{Target: "198.18.96.0/24", Now: now, Hold: 5,
		From: RenumberSide{
			Snapshot: Snapshot{Scope: old,
				Plan: []Assignment{{Address: "192.0.2.46", Name: "plotter.lab.test.", Device: "02:00:00:00:00:46", Owner: "Facilities"}, {Address: "192.0.2.10", Name: "ns.lab.test.", Device: "02:00:00:00:00:10", Owner: "Network team"}},
				Records: []Record{
					rec("lab.test.", "plotter.lab.test.", "A", 3600, "192.0.2.46"), rec("lab.test.", "ns.lab.test.", "A", 300, "192.0.2.10"), rec("lab.test.", "printer.lab.test.", "A", 20, "192.0.2.50"),
					rec("lab.test.", "old.lab.test.", "A", 20, "192.0.2.99"), rec("lab.test.", "mail.lab.test.", "TXT", 20, `"v=spf1 ip4:192.0.2.0/24 -all"`), rec("lab.test.", "web.lab.test.", "A", 20, "203.0.113.9"),
					rec("lab.test.", "version.lab.test.", "TXT", 20, `"release 1.92.0.2 at 10:30"`),
					rec("2.0.192.in-addr.arpa.", "46.2.0.192.in-addr.arpa.", "PTR", 3600, "plotter.lab.test."),
				},
				Network: DHCP{Lifetime: 7200, Pools: []string{"192.0.2.100-192.0.2.149"}, Options: map[string]string{"routers": "192.0.2.1", "domain-name-servers": "192.0.2.10"},
					Reservations: []Assignment{{Address: "192.0.2.46", Name: "plotter", Device: "02:00:00:00:00:46"}, {Address: "192.0.2.50", Name: "printer", Device: "02:00:00:00:00:01"}},
					Leases:       []Lease{{Address: "192.0.2.46", Device: "02:00:00:00:00:46", End: end}, {Address: "192.0.2.101", Device: "02:00:00:00:00:77", End: end + 60}, {Address: "192.0.2.102", Device: "02:00:00:00:00:78", End: now.Unix() - 5}},
				}},
			Changes: []Managed{{Plan: Plan{ID: "printer-07-001", Claim: Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:01", Owner: "Print team"}}, State: "verified"},
				{Plan: Plan{ID: "printer-06-001", Claim: Assignment{Address: "192.0.2.51", Name: "gone.lab.test.", Device: "02:00:00:00:00:06"}}, State: "retired"}},
		},
		To:        &RenumberSide{Snapshot: Snapshot{Scope: next, Network: DHCP{Lifetime: 7200, Pools: []string{"198.18.96.100-198.18.96.149"}, Options: map[string]string{"domain-name-servers": "192.0.2.10"}}}},
		Elsewhere: []Snapshot{{Scope: Scope{Site: "hamburg", Prefix: "198.18.0.0/24"}, Sources: []Source{{System: "Kea", Observed: now.Add(-2 * time.Hour)}}, Records: []Record{rec("other.test.", "print.other.test.", "A", 600, "192.0.2.46"), rec("lab.test.", "ns.lab.test.", "A", 300, "192.0.2.10")}, Network: DHCP{Options: map[string]string{"domain-name-servers": "192.0.2.10, 198.18.0.10"}}}},
	}
}

func device(t *testing.T, r Renumbering, from string) RenumberDevice {
	t.Helper()
	for _, d := range r.Devices {
		if d.From == from {
			return d
		}
	}
	t.Fatal("no device at", from)
	return RenumberDevice{}
}

func TestRenumber(t *testing.T) {
	now := time.Unix(1798200000, 0)
	in := moving(now)
	r, err := Renumber(in)
	if err != nil || !r.Ready || len(r.Problems) > 0 {
		t.Fatal(err, r.Problems)
	}
	if len(r.Devices) != 3 || r.Devices[0].To != "198.18.96.10" || r.Devices[1].To != "198.18.96.46" || r.Devices[2].To != "198.18.96.50" || r.Devices[2].Change != "printer-07-001" || r.Devices[1].Owner != "Facilities" || r.Devices[1].State != "waiting" {
		t.Errorf("%+v", r.Devices)
	}
	if r.Dynamic != 1 || r.Room != 50 || r.Leases != 2 || r.LastLease.Unix() != now.Unix()+3660 {
		t.Error(r.Dynamic, r.Room, r.Leases, r.LastLease)
	}
	var lines []string
	for _, x := range r.Records {
		lines = append(lines, strings.Join([]string{x.Name, x.Type, x.From, x.To, x.Note}, " "))
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{
		"plotter.lab.test. A 192.0.2.46 198.18.96.46 ", "old.lab.test. A 192.0.2.99  No planned device has this address",
		`mail.lab.test. TXT "v=spf1 ip4:192.0.2.0/24 -all"  This text names the old network`,
		"46.2.0.192.in-addr.arpa. PTR plotter.lab.test. 46.96.18.198.in-addr.arpa. plotter.lab.test. ",
		"print.other.test. A 192.0.2.46 198.18.96.46 Seen in the last saved data of site hamburg.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// The name server is in a zone of both sites and is listed once.
	if len(r.Records) != 7 || strings.Contains(text, "203.0.113.9") || strings.Contains(text, "version") {
		t.Error(len(r.Records), text)
	}
	if got := strings.Join(r.Settings, "\n"); got != "Clients of site berlin get domain-name-servers 192.0.2.10. Change it to 198.18.96.10.\nClients of site berlin get routers 192.0.2.1. The new network needs a router address of its own.\n"+
		"Clients of site berlin-new get domain-name-servers 192.0.2.10. Change it to 198.18.96.10.\nClients of site hamburg get domain-name-servers 192.0.2.10. Change it to 198.18.96.10." {
		t.Error(got)
	}
	if len(r.Steps) != 5 || r.Steps[0].When != "At least 60 minutes before" || !strings.Contains(r.Steps[2].What, "within 60 minutes for most devices, and within 2 hours") || r.Steps[4].When != "No earlier than 2 hours after the change" {
		t.Errorf("%+v", r.Steps)
	}
	if len(r.Notes) != 4 || !strings.Contains(r.Notes[2], "come from their last saved data. The oldest is from "+now.Add(-2*time.Hour).UTC().Format(time.RFC3339)+".") || !strings.Contains(r.Notes[3], "cannot see addresses in firewalls") || !strings.Contains(r.Notes[0], "manages 1 of these devices") || !strings.Contains(r.Notes[0], "up to 7205 seconds here") || !strings.Contains(r.Notes[1], "name it there with the option dhcp-server-identifier") {
		t.Error(r.Notes)
	}
	in.To.Network.Options["dhcp-server-identifier"] = "198.18.96.10"
	if r, err = Renumber(in); err != nil || len(r.Notes) != 3 {
		t.Error(r.Notes, err)
	}
}

// Everything in the DHCP servers counts, not only a clean list of addresses.
func TestRenumberFindsEverySetting(t *testing.T) {
	in := moving(time.Unix(1798200000, 0))
	in.From.Network.Options = map[string]string{"domain-name-servers": "192.0.2.10, ns9.example.com ::ffff:192.0.2.11"}
	in.From.Network.Relays = []string{"192.0.2.2", "203.0.113.1"}
	in.From.Network.Classes = []ClientClass{{Name: "phones", Options: map[string]string{"ntp-servers": "192.0.2.46"}}}
	in.Allowed = []string{"127.0.0.0/8", "192.0.2.0/24", "192.0.2.9"}
	r, err := Renumber(in)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(r.Settings, "\n")
	for _, want := range []string{
		"Clients of site berlin get domain-name-servers 192.0.2.10. Change it to 198.18.96.10.",
		"Clients of site berlin get domain-name-servers 192.0.2.11. No planned device",
		"Clients of site berlin in the class phones get ntp-servers 192.0.2.46. Change it to 198.18.96.46.",
		"Clients of site berlin reach the DHCP server through the relay 192.0.2.2. The new network needs a relay address of its own",
		"The resolver of site berlin answers clients from 192.0.2.0/24. Take that away once the old network is gone.",
		"The resolver of site berlin answers clients from 192.0.2.9/32. Take that away",
		"The resolver of site berlin does not answer clients from 198.18.96.0/24 yet. Allow that network before the change.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "203.0.113.1") || strings.Contains(text, "127.0.0.0") {
		t.Error(text)
	}
	// A lease without a known device never counts as one with a fixed address.
	in.From.Network.Reservations = append(in.From.Network.Reservations, Assignment{Address: "192.0.2.60", Device: OtherIdentifier})
	in.From.Network.Leases = append(in.From.Network.Leases, Lease{Address: "192.0.2.103", End: in.Now.Unix() + 60})
	if r, err = Renumber(in); err != nil || r.Dynamic != 2 {
		t.Error(r.Dynamic, err)
	}
	in.Target, in.To.Network.Pools = "198.18.96.0/30", nil
	if r, err = Renumber(in); err != nil || !slices.ContainsFunc(r.Records, func(x RenumberRecord) bool { return x.Note == "Its device has no place in the new network yet." }) {
		t.Errorf("%+v %v", r.Records, err)
	}
	in = moving(in.Now)
	in.Allowed = []string{"198.18.0.0/15"}
	if r, _ = Renumber(in); strings.Contains(strings.Join(r.Settings, " "), "The resolver of site") {
		t.Error(r.Settings)
	}
}

func TestRenumberConflicts(t *testing.T) {
	now := time.Unix(1798200000, 0)
	for name, tc := range map[string]struct {
		edit func(*RenumberInput)
		want string
	}{
		"no site there": {func(in *RenumberInput) { in.To = nil }, "nothing is known about addresses in use there"},
		"no room": {func(in *RenumberInput) {
			in.To.Network.Pools = []string{"198.18.96.100-198.18.96.100"}
			in.To.Network.Leases = []Lease{{Address: "198.18.96.100", Device: "02:00:00:00:00:99", End: now.Unix() + 9}}
		}, "1 devices without a fixed address need a lease, but the pools of the new network have 0"},
		"too small": {func(in *RenumberInput) { in.Target, in.To.Network.Pools = "198.18.96.0/30", nil }, "has no place in the new network"},
		"two devices": {func(in *RenumberInput) {
			in.From.Network.Reservations = append(in.From.Network.Reservations, Assignment{Address: "192.0.2.10", Device: "02:00:00:00:00:11"})
		}, "192.0.2.10 has two devices"},
	} {
		in := moving(now)
		tc.edit(&in)
		r, err := Renumber(in)
		if err != nil || r.Ready || !strings.Contains(strings.Join(r.Problems, "\n"), tc.want) {
			t.Error(name, err, r.Problems)
		}
	}
	// An address in use gives way to the lowest free one outside the pool.
	in := moving(now)
	in.To.Network.Reservations = []Assignment{{Address: "198.18.96.46", Device: "02:00:00:00:00:98"}, {Address: "198.18.96.1", Device: "02:00:00:00:00:97"}}
	in.To.Network.Pools = []string{"198.18.96.2-198.18.96.9", "198.18.96.40-198.18.96.60"}
	r, _ := Renumber(in)
	if d := device(t, r, "192.0.2.46"); d.To != "198.18.96.11" || !strings.Contains(d.Note, "198.18.96.46 is in use there by 02:00:00:00:00:98") {
		t.Errorf("%+v", d)
	}
	if d := device(t, r, "192.0.2.50"); d.To != "198.18.96.12" || !strings.Contains(d.Note, "in a pool") {
		t.Errorf("%+v", d)
	}
	for _, target := range []string{"192.0.2.0/25", "2001:db8::/64", "198.18.96.0/31", "198.18.96.1/24", "x"} {
		in := moving(now)
		in.Target = target
		if _, err := Renumber(in); err == nil {
			t.Error("accepted", target)
		}
	}
	// One device with two addresses gets two, also if it is known there already.
	in = moving(now)
	in.From.Network.Reservations = append(in.From.Network.Reservations, Assignment{Address: "192.0.2.47", Name: "plotter-2", Device: "02:00:00:00:00:46"})
	in.To.Network.Reservations = []Assignment{{Address: "198.18.96.70", Device: "02:00:00:00:00:46"}}
	r, _ = Renumber(in)
	if a, b := device(t, r, "192.0.2.46").To, device(t, r, "192.0.2.47").To; a != "198.18.96.70" || b != "198.18.96.47" {
		t.Error("two addresses became", a, b)
	}
	// A lease without an identifier and a range of the external plan are in use.
	in = moving(now)
	in.To.Network.Leases = []Lease{{Address: "198.18.96.10", End: now.Unix() + 60}}
	in.To.IPAM = &IPAM{Source: Source{System: "NetBox"}, Occupied: []Occupied{{First: "198.18.96.40", Last: "198.18.96.60", Object: "ip-range/1"}}}
	r, _ = Renumber(in)
	for _, d := range r.Devices {
		ip := netip.MustParseAddr(d.To)
		if d.To == "198.18.96.10" || !ip.Less(netip.MustParseAddr("198.18.96.40")) && ip.Less(netip.MustParseAddr("198.18.96.61")) {
			t.Error("an address in use was given away", d)
		}
	}
	// Another identifier of the same device is no second device.
	in = moving(now)
	in.From.Network.Reservations = append(in.From.Network.Reservations, Assignment{Address: "192.0.2.10", Device: OtherIdentifier})
	if r, _ = Renumber(in); !r.Ready || device(t, r, "192.0.2.10").Device != "02:00:00:00:00:10" {
		t.Error(r.Problems)
	}
}

func TestTextNamesNetwork(t *testing.T) {
	four, six := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:7::/48")
	for text, want := range map[string]bool{`"v=spf1 ip4:192.0.2.7 -all"`: true, `"v=spf1 ip4:192.0.0.0/16 -all"`: true, "host=192.0.2.1,x": true, "192.0.3.1": false, "300.0.2.1": false, "": false,
		`"v=spf1 IP6:2001:DB8:7::1 -all"`: false} {
		if namesNetwork(text, four) != want {
			t.Error(text)
		}
	}
	for text, want := range map[string]bool{`"v=spf1 IP6:2001:DB8:7::1 -all"`: true, `"v=spf1 ip6:2001:db8::/32 -all"`: true, "2001:db8:8::1": false, "at 10:30:15": false, "192.0.2.1": false} {
		if namesNetwork(text, six) != want {
			t.Error(text)
		}
	}
}

// The same report shows how far a move has come.
func TestRenumberProgress(t *testing.T) {
	now := time.Unix(1798200000, 0)
	in := moving(now)
	plotter := Lease{Address: "198.18.96.46", Device: "02:00:00:00:00:46", End: now.Unix() + 60}
	in.To.Network.Leases = []Lease{plotter}
	in.To.Network.Reservations = []Assignment{{Address: "198.18.96.46", Device: "02:00:00:00:00:46"}, {Address: "198.18.96.70", Device: "02:00:00:00:00:01"}}
	r, _ := Renumber(in)
	if device(t, r, "192.0.2.46").State != "moving" || device(t, r, "192.0.2.50").State != "waiting" || device(t, r, "192.0.2.50").To != "198.18.96.70" {
		t.Errorf("%+v", r.Devices)
	}
	// Its lease is new, but its name still leads to the old address.
	in.From.Network.Leases, in.From.Network.Reservations = nil, nil
	r, _ = Renumber(in)
	if device(t, r, "192.0.2.46").State != "moving" || r.Leases != 0 || r.LastLease != nil || len(r.Steps) != 5 {
		t.Errorf("%+v %+v", r.Devices, r.Steps)
	}
	// The name server has a static address, so only its name shows the move.
	at := func(name, address string) Record {
		return Record{Zone: "lab.test.", Name: name, Type: "A", TTL: 20, Values: []string{address}}
	}
	in.From.Records, in.Elsewhere = []Record{at("plotter.lab.test.", "198.18.96.46"), at("ns.lab.test.", "198.18.96.10")}, nil
	if r, _ = Renumber(in); len(r.Steps) == 1 ||
		device(t, r, "192.0.2.46").State != "moved" || device(t, r, "192.0.2.10").State != "moved" || device(t, r, "192.0.2.50").State != "waiting" {
		t.Errorf("a device is waiting: %+v %+v", r.Devices, r.Steps)
	}
	// The last device leaves, but the new network still hands out the old name
	// server. Only without that is the old network free.
	in.From.Changes = nil
	if r, _ = Renumber(in); len(r.Steps) == 1 {
		t.Errorf("a setting is left: %+v", r.Settings)
	}
	in.To.Network.Options = map[string]string{"domain-name-servers": "198.18.96.10"}
	if r, _ = Renumber(in); len(r.Steps) != 1 || !strings.Contains(r.Steps[0].What, "Every device has moved") {
		t.Errorf("%+v %+v", r.Devices, r.Steps)
	}
	// Its old reservation or its old reverse name could bring a device back.
	in.From.Network.Reservations = []Assignment{{Address: "192.0.2.46", Device: "02:00:00:00:00:46"}}
	if r, _ = Renumber(in); device(t, r, "192.0.2.46").State != "moving" || len(r.Steps) == 1 {
		t.Errorf("%+v", r.Devices)
	}
	in.From.Network.Reservations = nil
	in.From.Records = append(in.From.Records, Record{Zone: "2.0.192.in-addr.arpa.", Name: "46.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{"plotter.lab.test."}})
	if r, _ = Renumber(in); device(t, r, "192.0.2.46").State != "moving" {
		t.Errorf("%+v", r.Devices)
	}
	in.From.Records = append(in.From.Records, at("ns.lab.test.", "192.0.2.10"))
	if r, _ = Renumber(in); device(t, r, "192.0.2.10").State != "moving" {
		t.Errorf("%+v", r.Devices)
	}
}

// Nobody shares an address, whatever the two networks look like.
func TestRenumberGivesEveryDeviceItsOwnAddress(t *testing.T) {
	now := time.Unix(1798200000, 0)
	rnd := rand.New(rand.NewPCG(5, 6))
	for range 300 {
		in := moving(now)
		in.From.Plan, in.From.Changes, in.From.Network.Reservations = nil, nil, nil
		bits := 24 + rnd.IntN(4)
		in.Target = fmt.Sprintf("198.18.96.0/%d", bits)
		used := map[string]bool{}
		for i := range rnd.IntN(60) {
			a := Assignment{Address: fmt.Sprintf("192.0.2.%d", 1+rnd.IntN(254)), Name: fmt.Sprintf("d%d.lab.test.", i), Device: fmt.Sprintf("02:00:00:00:01:%02x", i)}
			if !used[a.Address] {
				used[a.Address] = true
				in.From.Plan = append(in.From.Plan, a)
			}
		}
		in.To.Network.Pools = nil
		for i := range rnd.IntN(20) {
			in.To.Network.Reservations = append(in.To.Network.Reservations, Assignment{Address: fmt.Sprintf("198.18.96.%d", 1+rnd.IntN(30)), Device: fmt.Sprintf("02:00:00:00:02:%02x", i)})
		}
		r, err := Renumber(in)
		if err != nil {
			t.Fatal(err)
		}
		target := netip.MustParsePrefix(in.Target)
		seen := map[string]bool{}
		for _, x := range in.To.Network.Reservations {
			seen[x.Address] = true
		}
		full := false
		for _, d := range r.Devices {
			if d.To == "" {
				full = true
				continue
			}
			ip := netip.MustParseAddr(d.To)
			if seen[d.To] || !target.Contains(ip) || isEdge(target, ip) {
				t.Fatal(in.Target, d)
			}
			seen[d.To] = true
		}
		// Someone is left out only if really nothing is free.
		if full && len(seen) < 1<<(32-bits)-2 {
			t.Fatal(in.Target, len(seen), r.Problems)
		}
	}
}

// Other sites have further zones, which can name the old network as well. As long
// as nobody has looked there, it must not look safe to remove.
func TestRenumberLooksIntoFurtherZones(t *testing.T) {
	now := time.Unix(1798200000, 0)
	in := moving(now)
	in.Further = []Snapshot{{Scope: Scope{Site: "hamburg"}, Records: []Record{{Zone: "example.com.", Name: "www.example.com.", Type: "A", TTL: 300, Values: []string{"192.0.2.46"}, ManagedType: true}}}}
	out, err := Renumber(in)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(out.Records, func(r RenumberRecord) bool { return r.Name == "www.example.com." })
	if i < 0 || out.Records[i].Site != "hamburg" || strings.Contains(out.Records[i].Note, "last saved data") {
		t.Fatalf("%+v", out.Records)
	}
	// Everything has moved.
	in.From.Records, in.From.Plan, in.From.Changes, in.From.Network.Reservations, in.From.Network.Leases, in.Elsewhere, in.Further = nil, nil, nil, nil, []Lease{}, nil, nil
	in.To.Network.Options = map[string]string{"domain-name-servers": "198.18.96.10"}
	last := func() string {
		out, err := Renumber(in)
		if err != nil || len(out.Steps) != 1 {
			t.Fatal(out.Steps, err)
		}
		return out.Steps[0].What
	}
	if text := last(); !strings.HasPrefix(text, "Every device has moved, and no active lease, record or setting of another site names") {
		t.Error(text)
	}
	in.Unsearched = []string{"branch.example."}
	if text := last(); !strings.Contains(text, "Look through these zones yourself, because it could not search them: branch.example.") {
		t.Error("a zone that nobody searched does not matter", text)
	}
	// Something that should have been searched could not be. That is no zone to look
	// through by hand, but a reason to keep the network.
	in.Blind = []string{"Site hamburg has no complete saved data."}
	if text := last(); strings.Contains(text, "emove the old network") || !strings.Contains(text, "Keep the old network until they are solved") {
		t.Error("the old network looks safe to remove", text)
	}
	if out, _ := Renumber(in); out.Ready || !slices.Contains(out.Problems, in.Blind[0]) {
		t.Error("the reason is missing", out.Problems)
	}
}
