// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func setting(typ, name string, values ...string) Record {
	if typ == DHCPType {
		return Record{Zone: DHCPZone, Name: name + "." + DHCPZone, Type: typ, Values: values}
	}
	return Record{Zone: AccessName, Name: name, Type: typ, Values: values}
}

// settingRules is a site with a subnet of its own and a few forwarded zones.
func settingRules() RecordRules {
	r := recordRules(set("old-server.lab.test.", "A", 60, "192.0.2.160"), set("170.2.0.192.in-addr.arpa.", "PTR", 60, "camera.example."))
	fixed := setting(DHCPType, "option-222", "0102")
	fixed.Policy = "it has only a number"
	r.Records = append(r.Records, setting(ForwardType, "lab.test.", "authority 192.0.2.10:5300"), setting(ForwardType, "corp.example.", "authority 198.51.100.53:53"), setting(ForwardType, "static.example.", "resolver 198.51.100.54:53"),
		setting(DHCPType, "pool", "192.0.2.100 - 192.0.2.149"), setting(DHCPType, "routers", "192.0.2.1"), setting(DHCPType, "ntp-servers", "192.0.2.5, 192.0.2.6"), setting(DHCPType, "renew-time", "900"), fixed)
	r.Own = map[string]bool{"corp.example.": true}
	r.Resolver, r.Servers = "192.0.2.10:53", []string{"192.0.2.10", "192.0.2.10"}
	r.DHCP = DHCPServer{Delegated: Range{"192.0.2.50", "192.0.2.59"}, Reserved: map[string]string{"192.0.2.175": "door"},
		General: map[string]string{"lease-time": "3600", "renew-time": "1800", "rebind-time": "3000", "domain-name-servers": "192.0.2.10", "domain-name": "lab.test"}}
	return r
}

func TestChangeSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		sheet, want string
		notes       []string
	}{
		"new forwarding":     {"name,type,value\nAD.example,FORWARD,authority 198.51.100.7", "ad.example. FORWARD: none -> authority 198.51.100.7:53", []string{"Everyone who asks this resolver gets the answers of 198.51.100.7:53 for ad.example. and everything below it.", "must hold ad.example. themselves"}},
		"two resolvers":      {"name,type,value\nad.example,forward,resolver 198.51.100.7:5353\nad.example,FORWARD,Resolver [2001:db8::53]", "ad.example. FORWARD: none -> resolver 198.51.100.7:5353 + resolver [2001:db8::53]:53", nil},
		"one more server":    {"action,name,type,value\nadd,corp.example,FORWARD,authority 198.51.100.55", "corp.example. FORWARD: authority 198.51.100.53:53 -> authority 198.51.100.53:53 + authority 198.51.100.55:53", nil},
		"forwarding goes":    {"action,name,type\ndelete,corp.example,FORWARD", "corp.example. FORWARD: authority 198.51.100.53:53 -> none", []string{"will look for the servers of corp.example. itself again"}},
		"everything else":    {"name,type,value\n.,FORWARD,resolver 198.51.100.7", ". FORWARD: none -> resolver 198.51.100.7:53", []string{"for every name without a rule of its own", "for your own zone 2.0.192.in-addr.arpa. as well"}},
		"above the own zone": {"name,type,value\ntest.,FORWARD,resolver 198.51.100.7", "test. FORWARD: none -> resolver 198.51.100.7:53", nil},
		"another router":     {"name,type,value\nrouters,DHCP,192.0.2.2", "routers.dhcp. DHCP: 192.0.2.1 -> 192.0.2.2", []string{"at the latest after 60 minutes"}},
		"own time servers":   {"name,type,value\nntp-servers,DHCP,\"192.0.2.7,192.0.2.5\"", "ntp-servers.dhcp. DHCP: 192.0.2.5, 192.0.2.6 -> 192.0.2.7, 192.0.2.5", nil},
		"in several lines":   {"name,type,value\nntp-servers,DHCP,192.0.2.9\nntp-servers,DHCP,192.0.2.5", "ntp-servers.dhcp. DHCP: 192.0.2.5, 192.0.2.6 -> 192.0.2.9, 192.0.2.5", nil},
		"one more member":    {"action,name,type,value\nadd,ntp-servers,DHCP,192.0.2.4", "ntp-servers.dhcp. DHCP: 192.0.2.5, 192.0.2.6 -> 192.0.2.5, 192.0.2.6, 192.0.2.4", nil},
		"one member less":    {"action,name,type,value\nremove,NTP-Servers.dhcp.,DHCP,192.0.2.5", "ntp-servers.dhcp. DHCP: 192.0.2.5, 192.0.2.6 -> 192.0.2.6", nil},
		"the last member":    {"action,name,type,value\nremove,routers,DHCP,192.0.2.1", "routers.dhcp. DHCP: 192.0.2.1 -> none", []string{"no longer get a router"}},
		"other resolver":     {"name,type,value\ndomain-name-servers,DHCP,198.51.100.7", "domain-name-servers.dhcp. DHCP: none -> 198.51.100.7", []string{"no longer ask the resolver of this site, 192.0.2.10", "uses the general domain-name-servers of the DHCP server so far: 192.0.2.10."}},
		"comma in a text":    {"name,type,value\nboot-file-name,DHCP,\"http://x/?a=1,2\"", `boot-file-name.dhcp. DHCP: none -> http://x/?a=1\,2`, nil},
		"longer leases":      {"name,type,value\nlease-time,DHCP,86400", "lease-time.dhcp. DHCP: none -> 86400", []string{"uses the general lease-time of the DHCP server so far: 3600.", "at the latest after 24 hours"}},
		"short leases":       {"name,type,value\nlease-time,DHCP,300\nrenew-time,DHCP,100\nrebind-time,DHCP,200", "lease-time.dhcp. DHCP: none -> 300", []string{"lose their address if the DHCP server is away for 5 minutes", "at the latest after 60 minutes"}},
		"back to general":    {"name,type,value\nrenew-time,DHCP,1800", "renew-time.dhcp. DHCP: 900 -> none", []string{"uses the general one of the DHCP server: 1800"}},
		"another pool":       {"action,name,type,value\nadd,pools,DHCP,192.0.2.160/28", "pool.dhcp. DHCP: 192.0.2.100 - 192.0.2.149 -> 192.0.2.100 - 192.0.2.149 + 192.0.2.160 - 192.0.2.175", []string{"192.0.2.160 (old-server.lab.test), 192.0.2.170 (camera.example), 192.0.2.175 (door)"}},
		"no pool":            {"action,name,type\ndelete,pool,DHCP", "pool.dhcp. DHCP: 192.0.2.100 - 192.0.2.149 -> none", []string{"only devices with a fixed address"}},
	} {
		list, notes, err := change(t, settingRules(), tc.sheet)
		if err != nil {
			t.Error(name, err)
			continue
		}
		if !slices.ContainsFunc(list, func(c SetChange) bool { return show(c) == tc.want }) {
			t.Errorf("%s: %s, want %s", name, show(list[0]), tc.want)
		}
		for _, want := range tc.notes {
			if !strings.Contains(strings.Join(notes, "\n"), want) {
				t.Errorf("%s: no %q in %q", name, want, notes)
			}
		}
	}
	r := settingRules()
	if _, _, err := change(t, r, "name,type,value\nlease-time,DHCP,3600"); err != ErrNoChange {
		t.Error("a time that already applies counts as a change", err)
	}
	r.Records = slices.DeleteFunc(r.Records, func(x Record) bool { return x.Type == ForwardType && x.Name == "lab.test." })
	if _, notes, err := change(t, r, "name,type,value\ntest.,FORWARD,resolver 198.51.100.7"); err != nil || !strings.Contains(strings.Join(notes, " "), "for your own zone lab.test. as well") {
		t.Error(notes, err)
	}
	if n := r.Learned([]SetChange{{Zone: DHCPZone, Name: "lease-time.dhcp.", Type: DHCPType, After: &SetState{Values: []string{"600"}}}}); n != time.Hour {
		t.Error("a device can keep its older lease for", n)
	}
}

func TestSettingRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ sheet, want string }{
		"own zone":              {"name,type,value\nx.lab.test,FORWARD,authority 198.51.100.7", "belongs to this site's own zone lab.test."},
		"own reverse zone":      {"action,name,type\ndelete,2.0.192.in-addr.arpa,FORWARD", "there is no"},
		"configured elsewhere":  {"action,name,type\ndelete,static.example,FORWARD", "the resolver's own configuration decides about static.example."},
		"itself":                {"name,type,value\nad.example,FORWARD,resolver 192.0.2.10", "would ask itself"},
		"both kinds":            {"name,type,value\nad.example,FORWARD,resolver 198.51.100.7\nad.example,FORWARD,authority 198.51.100.8", "either only servers that hold the zone"},
		"root of an authority":  {"name,type,value\n.,FORWARD,authority 198.51.100.7", "give other resolvers"},
		"short zone":            {"name,type,value\nad,FORWARD,authority 198.51.100.7", "write the full name of the zone"},
		"server by name":        {"name,type,value\nad.example,FORWARD,authority ns.ad.example", "write authority or resolver and the address"},
		"no kind":               {"name,type,value\nad.example,FORWARD,198.51.100.7", "write authority or resolver and the address"},
		"port 0":                {"name,type,value\nad.example,FORWARD,resolver 198.51.100.7:0", "write authority or resolver"},
		"pool for devices":      {"name,type,value\npool,DHCP,192.0.2.40 - 192.0.2.99", "zonectl gives the addresses from 192.0.2.50 to 192.0.2.59"},
		"pool outside":          {"name,type,value\npool,DHCP,192.0.3.40 - 192.0.3.99", "must lie inside 192.0.2.0/24"},
		"last address":          {"name,type,value\npool,DHCP,192.0.2.200 - 192.0.2.255", "without its first and last address"},
		"overlapping pools":     {"action,name,type,value\nadd,pool,DHCP,192.0.2.140 - 192.0.2.160", "overlaps another pool"},
		"pool with the router":  {"action,name,type,value\nadd,pool,DHCP,192.0.2.1 - 192.0.2.9", "would give away 192.0.2.1"},
		"pool with DNS":         {"action,name,type,value\nadd,pool,DHCP,192.0.2.10 - 192.0.2.19", "would give away 192.0.2.10"},
		"backwards":             {"name,type,value\npool,DHCP,192.0.2.99 - 192.0.2.60", "first and last address"},
		"far router":            {"name,type,value\nrouters,DHCP,198.51.100.1", "not an address inside 192.0.2.0/24"},
		"renew too late":        {"name,type,value\nrenew-time,DHCP,3600", "must grow in this order"},
		"no number":             {"name,type,value\nlease-time,DHCP,1 day", "a number of seconds"},
		"two times":             {"name,type,value\nlease-time,DHCP,4000\nlease-time,DHCP,5000", "lease-time takes one value"},
		"two texts":             {"name,type,value\ndomain-name,DHCP,a.test\ndomain-name,DHCP,b.test", "domain-name takes one text"},
		"member of a text":      {"action,name,type,value\nadd,domain-name,DHCP,a.test", "use set with the complete value"},
		"missing member":        {"action,name,type,value\nremove,ntp-servers,DHCP,192.0.2.99", "does not have the value 192.0.2.99"},
		"nothing of its own":    {"action,name,type\ndelete,domain-name,DHCP", "the subnet has no domain-name of its own"},
		"unreadable option":     {"name,type,value\noption-222,DHCP,0103", "zonectl cannot change option-222: it has only a number"},
		"IPv6 time":             {"name,type,value\npreferred-time,DHCP,600", "exists only for IPv6"},
		"blocks without IPv6":   {"name,type,value\nprefix-pool,DHCP,2001:db8:80::/44 /56", "exists only for IPv6"},
		"strange name":          {"name,type,value\na b,DHCP,1", "the name for DHCP is"},
		"a value in two lines":  {"name,type,value\ndomain-name,DHCP,\"a\nb\"", "in one line"},
		"access and everything": {"name,type,value\nresolver,ACCESS,0.0.0.0/0", "would open the resolver"},
	} {
		if _, _, err := change(t, settingRules(), tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		edit        func(*RecordRules)
		sheet, want string
	}{
		"redundant pair": {func(r *RecordRules) { r.DHCP.Fixed = "zonectl only reads a redundant pair" }, "name,type,value\nrouters,DHCP,192.0.2.2", "zonectl only reads a redundant pair"},
		"silent server":  {func(r *RecordRules) { r.Unread = map[string]string{DHCPType: "Kea socket unavailable"} }, "action,name,type\ndelete,routers,DHCP", "are unknown: Kea socket unavailable"},
		"no permission":  {func(r *RecordRules) { r.Writes = func(typ string) bool { return typ != ForwardType } }, "name,type,value\nad.example,FORWARD,resolver 198.51.100.7", "An operator can allow it with Forwarding"},
	} {
		r := settingRules()
		tc.edit(&r)
		if _, _, err := change(t, r, tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "silent server" {
			// The zones do not wait for the DHCP server.
			if _, _, err := change(t, r, "name,type,value\nnew,A,192.0.2.7"); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestSettingsOfAnIPv6Subnet(t *testing.T) {
	r := settingRules()
	r.Scope.Prefix, r.Scope.Reverse = "2001:db8:7::/64", "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
	r.DHCP.Delegated = Range{"2001:db8:7::50", "2001:db8:7::59"}
	r.DHCP.General = map[string]string{"lease-time": "4000", "preferred-time": "3000"}
	r.Records = []Record{setting(DHCPType, PoolName, "2001:db8:7::100 - 2001:db8:7::1ff")}
	list, notes, err := change(t, r, "name,type,value\nprefix-pools,DHCP,2001:db8:80::/44 /56\npreferred-time,DHCP,2000\ndns-servers,DHCP,2001:db8:7::10")
	if err != nil || show(list[0]) != "prefix-pool.dhcp. DHCP: none -> 2001:db8:80::/44 in parts of /56" || !strings.Contains(strings.Join(notes, " "), "Routers get their networks from these blocks") {
		t.Fatal(list, notes, err)
	}
	for sheet, want := range map[string]string{
		"name,type,value\nprefix-pool,DHCP,2001:db8:80::/44 /72":                             "between a /44 and a /64",
		"name,type,value\nprefix-pool,DHCP,2001:db8:80::1/44 /56":                            "as a block and the size of each part",
		"name,type,value\nprefix-pool,DHCP,2001:db8:80::/44 of /56":                          "as a block and the size of each part",
		"name,type,value\nprefix-pool,DHCP,2001:db8:7::/64 in parts of /64":                  "overlaps another pool",
		"name,type,value\npreferred-time,DHCP,5000":                                          "must not be longer than lease-time",
		"name,type,value\npool,DHCP,2001:db8:7::40 - 2001:db8:7::60":                         "to devices with a name",
		"name,type,value\nprefix-pool,DHCP,2001:db8:80::/44 /56 /60\npool,DHCP,192.0.2.0/24": "as a block",
	} {
		if _, _, err := change(t, r, sheet); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(sheet, err)
		}
	}
}

func TestOptionTexts(t *testing.T) {
	for _, x := range [][3]string{{"ntp-servers", "192.0.2.5,192.0.2.6", "192.0.2.5, 192.0.2.6"}, {"ntp-servers", " 192.0.2.5 ,, 192.0.2.6,", "192.0.2.5, 192.0.2.6"}, {"custom", `a\,b,c`, `a\,b, c`}, {"custom", `a\\,b`, `a\\, b`}, {"domain-name", "a,b", "a,b"}} {
		if got := OptionText(x[0], x[1]); got != x[2] {
			t.Error(x, got)
		}
	}
	for name, want := range map[string]string{"routers.dhcp.": "routers", "pool.dhcp.": "pool"} {
		if got := Shown(name, DHCPType, ""); got != want {
			t.Error(got)
		}
	}
	if Shown("ads.example.policy.test.", PolicyType, policyZone) != "ads.example" || Shown(AccessName, AccessType, "") != "resolver" || Shown("a.test.", "A", "") != "a.test." {
		t.Error("wrong names for people")
	}
}

func TestDevicesThatLeaveAPool(t *testing.T) {
	now := time.Unix(1000, 0)
	r := settingRules()
	leases := []Lease{{Address: "192.0.2.101", End: 2000}, {Address: "192.0.2.149", End: 2000}, {Address: "192.0.2.148", End: 900}, {Address: "192.0.2.50", End: 2000}, {Address: "192.0.2.147", End: 2000, State: 1}}
	smaller := func(pool string) []SetChange {
		return []SetChange{{Zone: DHCPZone, Name: "pool.dhcp.", Type: DHCPType, After: &SetState{Values: []string{pool}}}}
	}
	for pool, want := range map[string]string{"192.0.2.100 - 192.0.2.140": "One device has an address", "192.0.2.110 - 192.0.2.120": "2 devices have an address", "192.0.2.90 - 192.0.2.160": ""} {
		if got := r.Leaving(smaller(pool), leases, now); !strings.HasPrefix(got, want) || (got == "") != (want == "") {
			t.Errorf("%s: %q", pool, got)
		}
	}
}

func TestWhoSetAForwarding(t *testing.T) {
	at := func(n int64) *time.Time { t := time.Unix(n, 0); return &t }
	x := func(name string, after bool) []SetChange {
		c := SetChange{Zone: AccessName, Name: name, Type: ForwardType}
		if after {
			c.After = &SetState{Values: []string{"resolver 198.51.100.7:53"}}
		}
		return []SetChange{c}
	}
	// The order in which people asked is not the order in which it happened. A
	// removal that nobody confirmed can have failed, so the servers are still ours.
	got := Forwarded([]RecordChange{{ID: "a", Sent: at(9), Sets: x("a.example.", true)}, {ID: "b", Sent: at(5), Published: at(6), Sets: x("a.example.", false)}, {ID: "c", Sets: x("c.example.", true)},
		{ID: "d", Sent: at(7), Sets: x("d.example.", true)}, {ID: "e", Sent: at(8), Published: at(9), Sets: x("d.example.", false)},
		{ID: "f", Sent: at(7), Published: at(7), Sets: x("f.example.", true)}, {ID: "g", Sent: at(8), Sets: x("f.example.", false)}, {ID: "h", Sent: at(8), Sets: x("static.example.", false)}})
	if !got["a.example."] || got["c.example."] || got["d.example."] || !got["f.example."] || got["static.example."] {
		t.Error(got)
	}
	c := RecordChange{Sets: x("a.example.", true)}
	if c.Holder() != "the resolver" {
		t.Error(c.Holder())
	}
	c.Sets = append(c.Sets, SetChange{Type: "A"})
	if c.Holder() != "one of the servers" || (RecordChange{Sets: []SetChange{{Type: "A"}, {Type: PolicyType}}}).Holder() != "the DNS provider" {
		t.Error(c.Holder())
	}
}

// A setting changes through the same steps as a record, and an end that was
// approved finds it again.
func TestProlongASetting(t *testing.T) {
	r := settingRules()
	now := time.Now()
	until := now.Add(time.Hour)
	list, _, err := change(t, r, "name,type,value\nrouters,DHCP,192.0.2.2")
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.Records {
		if r.Records[i].Name == "routers.dhcp." {
			r.Records[i].Values = []string{"192.0.2.2"}
		}
	}
	steps, _ := ReadRecordSheet("name,type,value\nrouters,DHCP,192.0.2.2")
	if c, ok := r.Prolonged(steps, []RecordChange{{ID: "rec-0001", State: "verified", Until: &until, Sets: list}}, now); !ok || c.ID != "rec-0001" {
		t.Error("the end of a changed setting cannot move")
	}
}

// The resolver takes servers that look further in two steps. A run can end between
// them, and the zone is then neither as before nor as approved.
func TestForwardingHalfWay(t *testing.T) {
	sent := time.Unix(5, 0)
	set := func(name string, before, after *SetState) SetChange {
		return SetChange{Zone: AccessName, Name: name, Type: ForwardType, Before: before, After: after}
	}
	live := func(name string, values ...string) Record {
		return Record{Zone: AccessName, Name: name, Type: ForwardType, Values: values}
	}
	root := set(".", nil, &SetState{Values: []string{"resolver 198.51.100.7:53", "resolver 198.51.100.8:53"}})
	r := recordRules()
	r.Records = append(r.Records, live(".", "authority 198.51.100.7:53", "authority 198.51.100.8:53"))
	c := RecordChange{ID: "x", Sets: []SetChange{root}}
	if _, err := Remaining(c.Sets, r.During(c).Records); err == nil || r.Partly(c) != "" {
		t.Error("what someone else did counts as a part of a change that was never sent")
	}
	c.Sent = &sent
	if left, err := Remaining(c.Sets, r.During(c).Records); err != nil || len(left) != 1 || !strings.HasPrefix(r.Partly(c), "The resolver asks the new servers for all other names already") || !root.Half(r.Records) {
		t.Error("a change that stopped halfway cannot go on", left, err, r.Partly(c))
	}
	was := &SetState{Values: []string{"authority 192.0.2.77:53"}}
	c.Sets = []SetChange{set("corp.example.", was, &SetState{Values: []string{"resolver 198.51.100.7:53"}})}
	r.Records = []Record{live("corp.example.", "authority 198.51.100.7:53")}
	if left, err := Remaining(c.Sets, r.During(c).Records); err != nil || len(left) != 1 || r.Records[0].Values[0] != "authority 198.51.100.7:53" {
		t.Error("the state before was lost", left, err, r.Records)
	}
	for name, x := range map[string][]string{"others": {"authority 198.51.100.9:53"}, "one more": {"authority 198.51.100.7:53", "authority 198.51.100.8:53"}, "done": {"resolver 198.51.100.7:53"}, "as before": was.Values} {
		r.Records = []Record{live("corp.example.", x...)}
		if r.Partly(c) != "" || c.Sets[0].Half(r.Records) {
			t.Error(name, "counts as halfway")
		}
	}
	// The first step is the whole of this change.
	same := set("corp.example.", &SetState{Values: []string{"authority 198.51.100.7:53"}}, &SetState{Values: []string{"resolver 198.51.100.7:53"}})
	r.Records = []Record{live("corp.example.", "authority 198.51.100.7:53")}
	if same.Half(r.Records) {
		t.Error("the state before the change counts as halfway")
	}
}

func TestForwardingOfOwnZonesAndLoops(t *testing.T) {
	r := moreRules()
	r.Resolver, r.Self = "192.0.2.10:53", []string{"192.0.2.10:53", "127.0.0.1:53", "[2001:db8:7::10]:53"}
	for name, x := range map[string]struct{ sheet, want string }{
		"its own servers":     {"name,type,value\nexample.com,FORWARD,authority 192.0.2.10:5300", ""},
		"servers of others":   {"name,type,value\nexample.com,FORWARD,authority 203.0.113.66", "example.com. is a zone of this site, so the resolver may ask only its own servers for it: authority 192.0.2.10:5300"},
		"a further resolver":  {"name,type,value\n_msdcs.corp.example,FORWARD,resolver 203.0.113.66", "may ask only its own servers"},
		"below a further one": {"name,type,value\nx.example.com,FORWARD,authority 192.0.2.10:5300", "belongs to this site's own zone example.com.. Delegate"},
		"the site zone":       {"name,type,value\nlab.test,FORWARD,authority 192.0.2.10:5300", "belongs to this site's own zone lab.test."},
		"itself":              {"name,type,value\n.,FORWARD,resolver 192.0.2.10", "the resolver would ask itself at 192.0.2.10:53"},
		"itself inside":       {"name,type,value\n.,FORWARD,resolver 127.0.0.1", "the resolver would ask itself at 127.0.0.1:53"},
		"itself over IPv6":    {"name,type,value\n.,FORWARD,resolver 2001:db8:7::10", "the resolver would ask itself at [2001:db8:7::10]:53"},
	} {
		_, _, err := change(t, r, x.sheet)
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, notes, err := change(t, r, "name,type,value\n.,FORWARD,resolver 198.51.100.53")
	if text := strings.Join(notes, "\n"); err != nil || !strings.Contains(text, "your own zones as well") || !strings.Contains(text, "example.com.") {
		t.Error("nobody is told that the forwarder answers for further zones too", notes, err)
	}
}

// One server of a pair can lose a setting again, for example if it starts from its
// old file. The change is not done then, although the other server has it.
func TestSettingThatOneServerLacks(t *testing.T) {
	sent := time.Unix(5, 0)
	routers := SetChange{Zone: DHCPZone, Name: "routers.dhcp.", Type: DHCPType, After: &SetState{Values: []string{"192.0.2.1"}}}
	pool := SetChange{Zone: DHCPZone, Name: "pool.dhcp.", Type: DHCPType, Before: &SetState{Values: []string{"a"}}, After: &SetState{Values: []string{"b"}}}
	c := RecordChange{ID: "x", Sets: []SetChange{routers, pool}, Sent: &sent}
	r := recordRules()
	r.DHCP.Pair, r.DHCP.Apart = []string{"kea2", "kea1"}, []string{"pool", "routers"}
	r.Records = []Record{{Zone: DHCPZone, Name: routers.Name, Type: DHCPType, Values: []string{"192.0.2.1"}}, {Zone: DHCPZone, Name: pool.Name, Type: DHCPType, Values: []string{"b"}}}
	if left, err := r.Left(c); err != nil || len(left) != 2 {
		t.Error("the first server has it, so the change counts as done", left, err)
	}
	r.Records = []Record{{Zone: DHCPZone, Name: pool.Name, Type: DHCPType, Values: []string{"a"}}}
	if left, err := r.Left(c); err != nil || len(left) != 2 || r.Partly(c) == "" {
		t.Error("the second server has it, so the change counts as done", left, err)
	}
	r.DHCP.Apart = nil
	if left, err := r.Left(c); err != nil || len(left) != 2 || r.Partly(c) != "" {
		t.Error(left, err)
	}
	r.DHCP.Apart = []string{"ntp-servers"}
	if r.Partly(c) != "" || r.During(c).Known(c.Sets) == nil {
		t.Error("a difference that somebody else made belongs to this change")
	}
}
