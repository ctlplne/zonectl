// SPDX-License-Identifier: BUSL-1.1

package unpack

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

func sample() Bundle {
	rec := func(zone, name, typ string, ttl uint32, values ...string) ddi.Record {
		return ddi.Record{Zone: zone, Name: name, Type: typ, TTL: ttl, Values: values}
	}
	const f, r = "lab.test.", "2.0.192.in-addr.arpa."
	soa := "ns.lab.test. hostmaster.lab.test. 100 3600 600 86400 20"
	return Bundle{Format: "zonectl.local/v1", Exceptions: []string{"first\nsecond"}, Inventory: ddi.Snapshot{
		Scope: ddi.Scope{Tenant: "t", Site: "bench", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: f, Reverse: r, SubnetID: 7},
		Plan:  []ddi.Assignment{{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: "02:00:00:00:00:45", Owner: "Facilities, West", Tags: "office print"}},
		Records: []ddi.Record{
			rec(f, "plotter.lab.test.", "A", 20, "192.0.2.46"),
			rec(f, "owner.lab.test.", "TXT", 20, `"keep; this" "and \"that\""`),
			rec(f, "opaque.lab.test.", "TYPE65280", 60, `\# 3 010203`),
			rec(f, "alias.lab.test.", "CNAME", 60, "plotter.lab.test."),
			rec(f, f, "SOA", 60, soa), rec(f, f, "NS", 60, "ns.lab.test."), rec(f, f, "DNSKEY", 60, "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="),
			rec(r, r, "SOA", 60, soa), rec(r, r, "NS", 60, "ns.lab.test."), rec(r, "45.2.0.192.in-addr.arpa.", "PTR", 20, "unexpected.lab.test."),
		},
		Network: ddi.DHCP{Prefix: "192.0.2.0/24", Lifetime: 30, Renew: 8, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Options: map[string]string{"domain-name": "lab.test", "domain-name-servers": "192.0.2.10"},
			Reservations: []ddi.Assignment{{Address: "192.0.2.46", Device: "02:00:00:00:00:45", Name: "plotter."}, {Name: "by-circuit"}}, Relays: []string{"192.0.2.1"}},
	}}
}

func files(t *testing.T, b Bundle) map[string][]byte {
	t.Helper()
	out, err := Files(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rows(t *testing.T, raw []byte) [][]string {
	t.Helper()
	out, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestZoneFiles(t *testing.T) {
	b := sample()
	bad := func(typ, value string) {
		b.Inventory.Records = append(b.Inventory.Records, ddi.Record{Zone: "lab.test.", Name: "bad.lab.test.", Type: typ, TTL: 5, Values: []string{value}})
	}
	bad("LUA", `A "x"`)
	bad("A", "192.0.2.9\nevil.lab.test. 5 IN A 192.0.2.66")
	bad("A", "192.0.2.9 ; 192.0.2.10")
	bad("A", "")
	b.Inventory.Records = append(b.Inventory.Records,
		ddi.Record{Zone: "lab.test.", Name: "www.lab.test.", Type: "A", TTL: 5, Values: []string{"192.0.2.7"}, Policy: "alias"},
		ddi.Record{Zone: "lab.test.", Name: "off.lab.test.", Type: "A", TTL: 5, Disabled: []string{"192.0.2.8"}, HasComments: true})
	out := files(t, b)
	p := dns.NewZoneParser(strings.NewReader(string(out["zones/lab.test.zone"])), "", "")
	var got []string
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		got = append(got, rr.String())
	}
	if p.Err() != nil || len(got) != 6 || !strings.Contains(got[0], "\tSOA\t") || !strings.Contains(got[1], "\tNS\t") {
		t.Fatal(got, p.Err())
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"plotter.lab.test.\t20\tIN\tA\t192.0.2.46", `"keep; this" "and \"that\""`, `\# 3 010203`, "alias.lab.test.\t60\tIN\tCNAME\tplotter.lab.test."} {
		if !strings.Contains(all, want) {
			t.Error("missing", want)
		}
	}
	for _, no := range []string{"evil", "192.0.2.9", "192.0.2.7", "192.0.2.8", "DNSKEY"} {
		if strings.Contains(string(out["zones/lab.test.zone"]), no) {
			t.Error("kept", no)
		}
	}
	review := string(out["REVIEW.txt"])
	if strings.Contains(review, "as its primary") {
		t.Error("a correct SOA was questioned")
	}
	b.Inventory.Records[4].Values = []string{"a.misconfigured.example. h.lab.test. 1 3600 600 86400 20"}
	if !strings.Contains(string(files(t, b)["REVIEW.txt"]), "SOA record of lab.test. names a.misconfigured.example. as its primary") {
		t.Error("a placeholder in the SOA is not mentioned")
	}
	for _, want := range []string{"bad.lab.test. LUA cannot", "www.lab.test. A is decided", "off.lab.test. A has disabled values", "off.lab.test. A has comments", "lab.test. was signed", "- first second\n"} {
		if !strings.Contains(review, want) {
			t.Error("review lacks", want)
		}
	}
	if !strings.Contains(string(out["zones/2.0.192.in-addr.arpa.zone"]), "PTR\tunexpected.lab.test.") {
		t.Error("reverse zone")
	}
}

func TestFurtherZonesGetFiles(t *testing.T) {
	b := sample()
	soa := "ns.lab.test. h.lab.test. 1 3600 600 86400 20"
	for _, zone := range []string{"_msdcs.corp.example.", "0/25.3.0.192.in-addr.arpa."} {
		b.Zones = append(b.Zones, ddi.Record{Zone: zone, Name: zone, Type: "SOA", TTL: 60, Values: []string{soa}}, ddi.Record{Zone: zone, Name: zone, Type: "NS", TTL: 60, Values: []string{"ns.lab.test."}})
	}
	b.Zones = append(b.Zones, ddi.Record{Zone: "_msdcs.corp.example.", Name: "_ldap._tcp.dc._msdcs.corp.example.", Type: "SRV", TTL: 60, Values: []string{"0 100 389 dc1.corp.example."}})
	out := files(t, b)
	if text := string(out["zones/_msdcs.corp.example.zone"]); !strings.Contains(text, "SRV\t0 100 389 dc1.corp.example.") || len(out["zones/0-25.3.0.192.in-addr.arpa.zone"]) == 0 {
		t.Fatal(text)
	}
	b.Zones[0].Name = "a.other.test."
	if _, err := Files(b); err == nil {
		t.Error("a record outside its further zone")
	}
}

func TestResolverGetsFiles(t *testing.T) {
	b := sample()
	set := func(typ, name string, values ...string) ddi.Record {
		zone := ddi.AccessName
		if typ == ddi.DHCPType {
			zone = ddi.DHCPZone
		}
		return ddi.Record{Zone: zone, Name: name, Type: typ, Values: values}
	}
	b.Settings = []ddi.Record{
		set(ddi.AccessType, ddi.AccessName, "!192.0.2.66/32", "192.0.2.0/24", "2001:db8::/32", "192.0.2.0/24\nwebserver=yes"),
		set(ddi.ForwardType, ".", "resolver 198.51.100.1:53", "resolver [2001:db8::53]:5353"),
		set(ddi.ForwardType, "corp.example.", "authority 192.0.2.30:53"),
		set(ddi.ForwardType, "evil.example.\n+.", "authority 192.0.2.66:53"),
		set(ddi.ForwardType, "odd.example.", "authority 192.0.2.66:53;192.0.2.67"),
		set(ddi.DHCPType, "pool.dhcp.", "192.0.2.100 - 192.0.2.149"), set(ddi.DHCPType, "lease-time.dhcp.", "3600"),
		set(ddi.DHCPType, "ntp-servers.dhcp.", "192.0.2.5, 192.0.2.6"), set(ddi.DHCPType, "domain-name.dhcp.", "older.test"),
	}
	special := set(ddi.DHCPType, "time-servers.dhcp.", "192.0.2.7")
	special.Policy = "only some devices get it"
	custom, always, pool := set(ddi.DHCPType, "door-code.dhcp.", "17"), set(ddi.DHCPType, "domain-name-servers.dhcp.", "192.0.2.10"), set(ddi.DHCPType, "pool.dhcp.", "192.0.2.100 - 192.0.2.149")
	custom.Policy, always.Policy, pool.Policy = "it needs its definition from option-def of the server", "the server sends it to devices that do not ask for it as well (always-send)", "one of them has settings of its own"
	b.Settings = append(b.Settings, special, custom, always, pool)
	b.Inventory.Network.Unread = []string{"option ntp-servers", "option time-servers for class phones", "option time-servers", "option door-code"}
	b.Policy = "policy.test."
	b.Zones = []ddi.Record{{Zone: b.Policy, Name: b.Policy, Type: "SOA", TTL: 60, Values: []string{"ns.lab.test. h.lab.test. 1 3600 600 86400 20"}}, {Zone: b.Policy, Name: b.Policy, Type: "NS", TTL: 60, Values: []string{"ns.lab.test."}},
		{Zone: b.Policy, Name: "*.ads.example.policy.test.", Type: "CNAME", TTL: 60, Values: []string{"."}}, {Zone: b.Policy, Name: "32.66.2.0.192.rpz-ip.policy.test.", Type: "CNAME", TTL: 60, Values: []string{"rpz-passthru."}}}
	out := files(t, b)
	line := func(path string) string {
		_, body, _ := strings.Cut(string(out[path]), "Recursor.")
		_, body, _ = strings.Cut(body, "\n")
		return strings.TrimPrefix(body, "# are resolvers. All others hold the zone themselves.\n")
	}
	if got := line("resolver/forward-zones.txt"); got != "+.=198.51.100.1:53, [2001:db8::53]:5353\ncorp.example.=192.0.2.30:53\n" {
		t.Errorf("%q", got)
	}
	if got := line("resolver/allow-from.txt"); got != "!192.0.2.66/32\n192.0.2.0/24\n2001:db8::/32\n" {
		t.Errorf("%q", got)
	}
	if zone := string(out["zones/policy.test.zone"]); !strings.Contains(zone, "*.ads.example.policy.test.\t60\tIN\tCNAME\t.\n") || !strings.Contains(zone, "rpz-passthru.") {
		t.Error(zone)
	}
	kea, review := string(out["kea-dhcp4.json"]), string(out["REVIEW.txt"])
	if !strings.Contains(kea, "192.0.2.5, 192.0.2.6") || strings.Contains(kea, "older.test") || strings.Contains(kea, "3600") || strings.Contains(kea, "192.0.2.7") || strings.Contains(kea, "door-code") {
		t.Error(kea)
	}
	for _, want := range []string{`The network "192.0.2.0/24\nwebserver=yes" cannot be written`, `The servers for "evil.example.\n+." cannot be written`, `The servers for "odd.example." cannot`, "Load it as a response policy zone (RPZ)", "kea-dhcp4.json: option time-servers for class phones",
		"The option time-servers is not in kea-dhcp4.json: only some devices get it. Its data was: 192.0.2.7\n",
		"The option door-code is not in kea-dhcp4.json: it needs its definition from option-def of the server. Its data was: 17\n",
		"The option domain-name-servers stands in kea-dhcp4.json, but not completely: the server sends it to devices that do not ask for it as well (always-send).\n"} {
		if !strings.Contains(review, want) {
			t.Error("review lacks", want, review)
		}
	}
	if strings.Contains(review, "ntp-servers") || strings.Contains(review, "The option pool") || strings.Contains(review, "json: option door-code") {
		t.Error("something is called missing twice, or although the file has it", review)
	}
}

// Colleagues who never saw zonectl have to know what to do, and what to decide.
func TestReviewStandsByItself(t *testing.T) {
	b := sample()
	at := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"PowerDNS lab.test.", "PowerDNS 2.0.192.in-addr.arpa.", "Kea subnet", "Kea leases"} {
		b.Inventory.Sources = append(b.Inventory.Sources, ddi.Source{System: name, Location: "bench/internal", Observed: at, Expires: at.Add(30 * time.Second)})
	}
	b.Inventory.Network.Leases = []ddi.Lease{{Address: "192.0.2.46", Device: "02:00:00:00:00:45", Start: at.Unix(), End: at.Unix() + 60}}
	apart := b.Inventory.Disagreements(b.Inventory.Read())
	if len(apart) != 1 {
		t.Fatal(apart)
	}
	b.Exceptions = append(b.Exceptions, apart[0])
	out := files(t, b)
	review := string(out["REVIEW.txt"])
	first, use, rest := strings.Index(review, "Decide first, because the plan and the services disagree"), strings.Index(review, "How to use the files"), strings.Index(review, "Left out or changed")
	if first < 0 || use < first || rest < use || strings.Count(review, "disagree about plotter.lab.test.") != 1 || strings.Index(review, "disagree about plotter.lab.test.") > use {
		t.Error(review)
	}
	for _, want := range []string{"pdnsutil load-zone lab.test zones/lab.test.zone", "kea-dhcp4 -t FILE", "One lease was seen", "If a number is missing", "findings.csv lists"} {
		if !strings.Contains(review, want) {
			t.Error("review lacks", want)
		}
	}
	if list := rows(t, out["findings.csv"]); len(list) != len(b.Inventory.Findings(at))+1 || len(list) < 3 || !slices.Equal(list[0], []string{"address", "name", "source", "problem", "action"}) {
		t.Error(list)
	}
	if strings.Contains(string(files(t, Bundle{Format: b.Format, Inventory: ddi.Snapshot{Scope: b.Inventory.Scope, Records: b.Inventory.Records, Network: ddi.DHCP{Prefix: b.Inventory.Scope.Prefix}}})["REVIEW.txt"]), "Decide first") {
		t.Error("a disagreement without a plan")
	}
}

func TestDomainRegisterGetsAFile(t *testing.T) {
	b := sample()
	if len(files(t, b)["domains.csv"]) > 0 {
		t.Error("a file without any domain")
	}
	b.Domains = []ddi.Registration{{Name: "example.com.", Registrar: "=cmd()", Owner: "'Web, team", Expires: "2027-01-31", Renewal: "manual", Nameservers: []string{"ns1.example.net.", "ns2.example.net."}}}
	raw := files(t, b)["domains.csv"]
	if got, err := ddi.Registrations(strings.NewReader(string(raw))); err != nil || fmt.Sprint(got) != fmt.Sprint(b.Domains) {
		t.Error(got, err)
	}
	if rows(t, raw)[1][1] != "'=cmd()" {
		t.Error("a spreadsheet would run this text", string(raw))
	}
}

func TestAliasBesideOthersIsNamed(t *testing.T) {
	b := sample()
	b.Inventory.Records = append(b.Inventory.Records, ddi.Record{Zone: "lab.test.", Name: "alias.lab.test.", Type: "TXT", TTL: 60, Values: []string{`"x"`}})
	if text := string(files(t, b)["REVIEW.txt"]); !strings.Contains(text, "alias.lab.test. has a CNAME beside TXT.") {
		t.Fatal(text)
	}
}

func TestUnpackRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Bundle){
		"other format":   func(b *Bundle) { b.Format = "x" },
		"no site":        func(b *Bundle) { b.Inventory.Scope = ddi.Scope{} },
		"path":           func(b *Bundle) { b.Inventory.Records[0].Zone = "../../x." },
		"foreign record": func(b *Bundle) { b.Inventory.Records[0].Name = "a.other.test." },
		"missing zone":   func(b *Bundle) { b.Inventory.Records = b.Inventory.Records[:7] },
		"second SOA":     func(b *Bundle) { b.Inventory.Records = append(b.Inventory.Records, b.Inventory.Records[4]) },
		"other subnet":   func(b *Bundle) { b.Inventory.Network.Prefix = "198.51.100.0/24" },
		"held elsewhere": func(b *Bundle) {
			b.Inventory.IPAM = &ddi.IPAM{Occupied: []ddi.Occupied{{First: "10.0.0.1", Last: "10.0.0.1"}}}
		},
		"held unreadable": func(b *Bundle) { b.Inventory.IPAM = &ddi.IPAM{Occupied: []ddi.Occupied{{First: "x", Last: "y"}}} },
	} {
		b := sample()
		edit(&b)
		if _, err := Files(b); err == nil {
			t.Error("accepted", name)
		}
	}
}

func TestPlanAndSubnet(t *testing.T) {
	b := sample()
	out := files(t, b)
	plan, err := b.Inventory.Scope.CSV(strings.NewReader(string(out["plan.csv"])))
	if err != nil || !slices.Equal(plan, b.Inventory.Plan) {
		t.Fatal(plan, err)
	}
	var conf struct {
		Dhcp4 struct {
			Lifetime int  `json:"valid-lifetime"`
			Rebind   *int `json:"rebind-timer"`
			Subnets  []struct {
				ID           int
				Relay        map[string][]string
				Options      []map[string]string `json:"option-data"`
				Reservations []map[string]string
			} `json:"subnet4"`
		}
	}
	if err := json.Unmarshal(out["kea-dhcp4.json"], &conf); err != nil {
		t.Fatal(err)
	}
	n := conf.Dhcp4.Subnets[0]
	if conf.Dhcp4.Lifetime != 30 || conf.Dhcp4.Rebind != nil || n.ID != 7 || n.Relay["ip-addresses"][0] != "192.0.2.1" || len(n.Options) != 2 || len(n.Reservations) != 1 || n.Reservations[0]["hw-address"] != "02:00:00:00:00:45" || n.Reservations[0]["hostname"] != "plotter" {
		t.Fatal(string(out["kea-dhcp4.json"]))
	}
	if !strings.Contains(string(out["REVIEW.txt"]), `A reservation for "by-circuit"`) {
		t.Error("a dropped reservation is not mentioned")
	}
}

// Whoever asks for a device chooses its owner, and an operator opens the export.
func TestNoTextRunsInASpreadsheet(t *testing.T) {
	b := sample()
	for i, owner := range []string{`=HYPERLINK("https://example.test")`, "+49 30 1234", "-1+cmd|' /C calc'!A0", "@team", "'s-Hertogenbosch", "'=quoted"} {
		b.Inventory.Plan = append(b.Inventory.Plan, ddi.Assignment{Address: fmt.Sprintf("192.0.2.%d", 61+i), Name: fmt.Sprintf("n%d.lab.test.", i), Device: fmt.Sprintf("02:00:00:00:01:%02x", i), Owner: owner, Tags: "x"})
	}
	out := files(t, b)
	for _, row := range rows(t, out["plan.csv"]) {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Error("plan.csv would run", cell)
			}
		}
	}
	plan, err := b.Inventory.Scope.CSV(strings.NewReader(string(out["plan.csv"])))
	if err != nil || !slices.Equal(plan, b.Inventory.Plan) {
		t.Fatal(plan, err)
	}
	got := map[string]string{}
	for _, row := range rows(t, out["netbox/13-ip-addresses.csv"]) {
		got[row[0]] = row[2]
	}
	if got["192.0.2.61/24"] != `'=HYPERLINK("https://example.test")` || got["192.0.2.62/24"] != "+49 30 1234" || got["192.0.2.63/24"] != "'-1+cmd|' /C calc'!A0" || got["192.0.2.64/24"] != "'@team" || got["192.0.2.65/24"] != "'s-Hertogenbosch" {
		t.Error(got)
	}
	if n := strings.Count(string(out["REVIEW.txt"]), "Remove it in NetBox."); n != 6 {
		t.Error("the marks in the NetBox files are not named", n)
	}
}

func TestIPv6Files(t *testing.T) {
	b := sample()
	s := &b.Inventory
	s.Scope.Prefix, s.Scope.Reverse = "2001:db8:7::/64", "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	s.Network.Prefix, s.Network.Relays = s.Scope.Prefix, nil
	s.Network.Reservations = []ddi.Assignment{{Address: "2001:db8:7::45", Device: "00:03:00:01:02:00:00:00:00:45", Name: "plotter."}}
	for i := range s.Records {
		if s.Records[i].Zone != "lab.test." {
			s.Records[i] = ddi.Record{Zone: s.Scope.Reverse, Name: s.Scope.Reverse, Type: "NS", TTL: 60, Values: []string{"ns.lab.test."}}
		}
	}
	s.Network.Pools, s.Network.Delegated = []string{"2001:db8:7::100/120", "2001:db8:7:0:8000::/80"}, []string{"2001:db8:7:0:8000::/80"}
	s.Network.Unread = []string{"reservation 2001:db8:7::46: option-data"}
	out := files(t, b)
	if raw := string(out["kea-dhcp6.json"]); strings.Contains(raw, "8000::") || !strings.Contains(raw, "::100/120") {
		t.Error("a pool of prefixes became one of addresses", raw)
	}
	for _, want := range []string{"2001:db8:7:0:8000::/80 is a pool of prefixes for routers.", "is not in kea-dhcp6.json: reservation 2001:db8:7::46: option-data"} {
		if !strings.Contains(string(out["REVIEW.txt"]), want) {
			t.Error("the review does not name", want)
		}
	}
	if raw := string(out["kea-dhcp6.json"]); !strings.Contains(raw, `"duid": "00:03:00:01:02:00:00:00:00:45"`) || !strings.Contains(raw, `"subnet6"`) || out["netbox/12-ip-ranges.csv"] != nil || out["netbox/13-ip-addresses.csv"] != nil {
		t.Fatal(raw)
	}
	if !strings.Contains(string(out["REVIEW.txt"]), "has no SOA record") {
		t.Error("a missing SOA is not mentioned")
	}
}

func TestNetBoxFiles(t *testing.T) {
	b := sample()
	out := files(t, b)
	got := rows(t, out["netbox/13-ip-addresses.csv"])
	if len(got) != 2 || !slices.Equal(got[1], []string{"192.0.2.45/24", "", "Facilities, West", "active", "plotter.lab.test", "plotter.lab.test", "port", "office,print"}) {
		t.Fatal(got)
	}
	b.Inventory.Plan = append(b.Inventory.Plan, b.Inventory.Plan[0])
	if out = files(t, b); len(rows(t, out["netbox/13-ip-addresses.csv"])) != 2 || !strings.Contains(string(out["REVIEW.txt"]), "The plan repeats plotter.lab.test.") {
		t.Error("a repeated row must be left out and named")
	}
	a := b.Inventory.Plan[0]
	second := a
	second.Address, second.Owner, second.Device, second.Name = "192.0.2.47", "Facilities west", "02:00:00:00:00:47", "b.lab.test."
	b.Inventory.IPAM = &ddi.IPAM{Routing: "VRF 5 blue team", Rows: []ddi.IPAMRow{
		{Assignment: a, Node: "plotter", Interface: "eth0", Kept: map[string]string{"description": "Kept, with a comma", "cf_room": "4"}},
		{Assignment: second, Node: "plotter", Interface: "eth1", Unmapped: []string{"comments"}},
	}, Occupied: []ddi.Occupied{
		{First: "192.0.2.51", Last: "192.0.2.51", Object: "ip-address/3", Name: "spare.lab.test.", Device: "02:00:00:00:00:51", Reason: "Its status is reserved.", Kept: map[string]string{"description": "spare"}},
		{First: "192.0.2.52", Last: "192.0.2.53", Object: "ip-range/1", Reason: "=HYPERLINK(1)"},
		{First: "192.0.2.64", Last: "192.0.2.127", Object: "prefix/9"},
	}}
	out = files(t, b)
	got = rows(t, out["netbox/13-ip-addresses.csv"])
	if len(got) != 4 || !slices.Equal(got[0][8:], []string{"cf_room", "description"}) || !slices.Equal(got[1][8:], []string{"4", "Kept, with a comma"}) || got[1][1] != "blue team" ||
		!slices.Equal(got[3], []string{"192.0.2.51/24", "blue team", "", "reserved", "spare.lab.test", "", "", "", "", "spare"}) {
		t.Fatal(got)
	}
	if got := rows(t, out["netbox/08-devices.csv"]); len(got) != 2 {
		t.Error("one device with two ports became", got)
	}
	if got := rows(t, out["netbox/02-tenants.csv"]); len(got) != 3 || got[1][1] == got[2][1] {
		t.Error("tenants share a slug", got)
	}
	if got := rows(t, out["netbox/11-prefixes.csv"]); len(got) != 3 || got[2][0] != "192.0.2.64/26" {
		t.Error("child prefix", got)
	}
	if got := rows(t, out["netbox/12-ip-ranges.csv"]); len(got) != 2 || got[1][0] != "192.0.2.52/24" {
		t.Error("range", got)
	}
	got = rows(t, out["source-records.csv"])
	if len(got) != 6 || !slices.Equal(got[2], []string{"ip-address/0", "192.0.2.47", "192.0.2.47", "b.lab.test.", "02:00:00:00:00:47", "Facilities west", "", "comments"}) ||
		!slices.Equal(got[3], []string{"ip-address/3", "192.0.2.51", "192.0.2.51", "spare.lab.test.", "02:00:00:00:00:51", "", "Its status is reserved.", ""}) || got[4][2] != "192.0.2.53" || got[4][6] != "'=HYPERLINK(1)" {
		t.Error("source records", got)
	}
	for _, want := range []string{"held 3 addresses or ranges that are not devices. plan.csv cannot hold them", "values that zonectl did not read: comments", "02:00:00:00:00:51", "Create the custom fields"} {
		if !strings.Contains(string(out["REVIEW.txt"]), want) {
			t.Error("review lacks", want)
		}
	}
}

func TestFilesIncludeManagedDevices(t *testing.T) {
	b := sample()
	change := func(id, state, address, device string) Change {
		return Change{State: state, Plan: ddi.Plan{ID: id, Scope: b.Inventory.Scope, RetireOn: "2030-01-01", Claim: ddi.Assignment{Address: address, Name: id + ".lab.test.", Device: device, Owner: "Facilities"}}}
	}
	known := change("known", "verified", b.Inventory.Plan[0].Address, b.Inventory.Plan[0].Device)
	other := change("other-site", "verified", "192.0.2.59", "02:00:00:00:00:59")
	other.Plan.Scope.Site = "elsewhere"
	b.Ownership = []Change{known, other, change("printer-08", "verified", "192.0.2.50", "02:00:00:00:00:08"), change("asked", "proposed", "192.0.2.51", "02:00:00:00:00:09"), change("gone", "retired", "192.0.2.52", "02:00:00:00:00:07")}
	out := files(t, b)
	plan, err := b.Inventory.Scope.CSV(strings.NewReader(string(out["plan.csv"])))
	if err != nil || len(plan) != 2 || plan[1].Address != "192.0.2.50" {
		t.Fatal(plan, err)
	}
	if got := rows(t, out["netbox/13-ip-addresses.csv"]); len(got) != 3 || got[2][4] != "printer-08.lab.test" {
		t.Fatal(got)
	}
	if !strings.Contains(string(out["REVIEW.txt"]), "printer-08.lab.test. at 192.0.2.50 was added by change printer-08") {
		t.Fatal(string(out["REVIEW.txt"]))
	}
}

func TestReservedAddressWithoutLease(t *testing.T) {
	b := sample()
	at := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"PowerDNS lab.test.", "PowerDNS 2.0.192.in-addr.arpa.", "Kea subnet", "Kea leases"} {
		b.Inventory.Sources = append(b.Inventory.Sources, ddi.Source{System: name, Location: "bench/internal", Observed: at, Expires: at.Add(30 * time.Second)})
	}
	b.Inventory.Network.Leases = []ddi.Lease{}
	const missing = "No PTR for the reserved address 192.0.2.46"
	apart := b.Inventory.Disagreements(at)
	if len(apart) != 1 || !strings.Contains(apart[0], missing) {
		t.Fatal(apart)
	}
	old, _, _ := strings.Cut(apart[0], " "+missing)
	b.Exceptions = append(b.Exceptions, old, "Keep this unrelated note.")
	review := string(files(t, b)["REVIEW.txt"])
	if strings.Count(review, old) != 1 || !strings.Contains(review, "Keep this unrelated note.") ||
		!strings.Contains(review, fmt.Sprintf("%d findings in the archived observations", len(b.Inventory.Findings(at)))) {
		t.Fatal(review)
	}
	check := func(b Bundle, want bool) {
		t.Helper()
		out := files(t, b)
		for _, file := range []string{"REVIEW.txt", "findings.csv"} {
			if strings.Contains(string(out[file]), missing) != want {
				t.Errorf("%s missing PTR warning, want %t", file, want)
			}
		}
		if strings.Contains(string(out["zones/2.0.192.in-addr.arpa.zone"]), "plotter.lab.test.") {
			t.Fatal("a review must not change the zone")
		}
	}
	check(b, true)
	b.Inventory.Sources[1].Problem = "unavailable"
	check(b, false)
	b.Inventory.Sources[1].Problem = ""
	b.Inventory.Network.Reservations[0].Device = "02:00:00:00:00:99"
	check(b, false)
	b.Inventory.Network.Reservations[0].Device = b.Inventory.Plan[0].Device
	b.Inventory.Records = append(b.Inventory.Records, ddi.Record{Zone: b.Inventory.Scope.Reverse, Name: "46.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 20, Values: []string{"other.lab.test."}})
	check(b, false)
	for _, file := range []string{"REVIEW.txt", "findings.csv"} {
		if !strings.Contains(string(files(t, b)[file]), "points to other.lab.test.") {
			t.Errorf("different PTR missing from %s", file)
		}
	}
}

func TestArchiveExplainsCoverageAndExpiry(t *testing.T) {
	b := sample()
	when := time.Date(2026, 12, 26, 7, 40, 19, 0, time.UTC)
	b.Created = when
	b.Inventory.Sources = []ddi.Source{
		{System: "Kea leases", Observed: when, Expires: when.Add(30 * time.Second)},
		{System: "PowerDNS lab.test.", Problem: "temporarily unavailable"},
	}
	b.Inventory.Network.Leases = []ddi.Lease{
		{Address: "192.0.2.50", Start: when.Unix() - 7, End: when.Unix() + 23},
		{Address: "192.0.2.51", Start: when.Unix(), End: 0},
	}
	b.Inventory.Records = append(b.Inventory.Records, ddi.Record{Zone: "lab.test.", Name: "odd.lab.test.", Type: "TXT", Values: []string{`"hello"`, "bad\nrecord"}, Disabled: []string{"off"}})
	out := files(t, b)
	review := string(out["REVIEW.txt"])
	for _, want := range []string{"Kea leases observed 2026-12-26T07:40:19Z, expires 2026-12-26T07:40:49Z", "PowerDNS lab.test. unavailable", "192.0.2.50 from 2026-12-26T07:40:12Z to 2026-12-26T07:40:42Z", "192.0.2.51 has no reliable lease interval", "Check the live lease store before reuse"} {
		if !strings.Contains(review, want) {
			t.Errorf("missing %q", want)
		}
	}
	list := string(out["findings.csv"])
	for _, want := range []string{"TXT is outside device changes", "Copied 1 of 1 values to zones/lab.test.zone", "Copied 1 of 3 values to zones/lab.test.zone", "DNSKEY is outside device changes,No values copied"} {
		if !strings.Contains(list, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(list, "outside adapter coverage") || strings.Contains(list, "lab.test..") {
		t.Error("ambiguous advice")
	}
}

func TestReviewBoundsPeerLeaseTimes(t *testing.T) {
	b := sample()
	b.Inventory.Peer = &ddi.KeaPeer{Source: ddi.Source{System: "Second server"}}
	for i := range 11 {
		b.Inventory.Peer.Network.Leases = append(b.Inventory.Peer.Network.Leases, ddi.Lease{
			Address: fmt.Sprintf("192.0.2.%d", i+100), Start: 42, End: 1<<63 - 1,
		})
	}
	text := string(files(t, b)["REVIEW.txt"])
	for _, want := range []string{"Second server has no reliable observation interval", "Kea peer 192.0.2.100 has no reliable lease interval", "first 10 of 11 observations from Kea peer"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(text, "Kea peer 192.0.2.110") {
		t.Fatal("unbounded lease details")
	}
}
