// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func inZone(zone string, r Record) Record { r.Zone = zone; return r }

// moreRules adds a public zone, a zone below the one of the site, and one with a
// name that Windows domains use.
func moreRules() RecordRules {
	soa := "ns.lab.test. admin.lab.test. 7 7200 900 1209600 300"
	r := recordRules(set("dev.lab.test.", "NS", 3600, "ns.dev.lab.test."), set("ns.dev.lab.test.", "A", 3600, "192.0.2.54"))
	r.More = []string{"example.com.", "dev.lab.test.", "_msdcs.corp.example."}
	r.Homes = map[string][]string{}
	for _, zone := range r.zones() {
		r.Homes[zone] = []string{"192.0.2.10:5300"}
	}
	for zone, list := range map[string][]Record{
		"example.com.":         {set("example.com.", "SOA", 3600, soa), set("example.com.", "NS", 3600, "ns1.dns.example."), set("example.com.", "A", 300, "198.51.100.10"), set("www.example.com.", "CNAME", 300, "web.lab.test."), set("*.example.com.", "A", 300, "198.51.100.11")},
		"dev.lab.test.":        {set("dev.lab.test.", "SOA", 3600, soa), set("dev.lab.test.", "NS", 60, "ns.dev.lab.test.", "ns2.dev.lab.test."), set("ns.dev.lab.test.", "A", 60, "192.0.2.54"), set("app.dev.lab.test.", "A", 60, "192.0.2.90")},
		"_msdcs.corp.example.": {set("_msdcs.corp.example.", "SOA", 3600, soa), set("_ldap._tcp.dc._msdcs.corp.example.", "SRV", 600, "0 100 389 dc1.corp.example.")},
	} {
		for _, x := range list {
			r.Records = append(r.Records, SameSpelling([]Record{inZone(zone, x)})...)
		}
	}
	return r
}

func TestRecordsOfFurtherZones(t *testing.T) {
	for name, tc := range map[string]struct{ sheet, zone, want, note string }{
		"full name":             {"name,type,value\nshop.example.com,A,198.51.100.12", "example.com.", "shop.example.com. A: none -> 198.51.100.12", "Someone who asked for shop.example.com. A before"},
		"the zone itself":       {"name,type,value\nexample.com,A,198.51.100.12", "example.com.", "example.com. A: 198.51.100.10 -> 198.51.100.12", ""},
		"short name":            {"name,type,value\nshop,A,192.0.2.12", "lab.test.", "shop.lab.test. A: none -> 192.0.2.12", ""},
		"below a managed zone":  {"action,name,type,value\nadd,app.dev,A,192.0.2.91", "dev.lab.test.", "app.dev.lab.test. A: 192.0.2.90 -> 192.0.2.90 + 192.0.2.91", ""},
		"apex of the lower one": {"name,type,value\ndev,MX,10 app.dev.lab.test", "dev.lab.test.", "dev.lab.test. MX: none -> 10 app.dev.lab.test.", ""},
		"delegation above it":   {"name,type,value\ndev,NS,ns.dev.lab.test\ndev,NS,ns1.dns.example", "lab.test.", "dev.lab.test. NS: ns.dev.lab.test. -> ns.dev.lab.test. + ns1.dns.example.", ""},
		"signature above it":    {"name,type,value\ndev,DS,60485 13 2 " + strings.Repeat("AB", 32), "lab.test.", "dev.lab.test. DS: none -> 60485 13 2 " + strings.Repeat("AB", 32), ""},
		"underscores":           {"action,name,type,value\nadd,_ldap._tcp.dc._msdcs.corp.example,SRV,0 100 389 dc2.corp.example", "_msdcs.corp.example.", "_ldap._tcp.dc._msdcs.corp.example. SRV: 0 100 389 dc1.corp.example. -> 0 100 389 dc1.corp.example. + 0 100 389 dc2.corp.example.", ""},
		"users in other zones":  {"action,name,type\ndelete,web,A", "lab.test.", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> none", "These records still point to web.lab.test.: www.example.com. CNAME, www.lab.test. CNAME."},
		"a site zone as target": {"name,type,value\nmail.example.com,CNAME,mail.lab.test", "example.com.", "mail.example.com. CNAME: none -> mail.lab.test.", ""},
	} {
		r := moreRules()
		list, notes, err := change(t, r, tc.sheet)
		if err != nil {
			t.Error(name, err)
			continue
		}
		if show(list[0]) != tc.want || list[0].Zone != tc.zone || !strings.Contains(strings.Join(notes, "\n"), tc.note) {
			t.Errorf("%s: %s in %s, want %s in %s: %q", name, show(list[0]), list[0].Zone, tc.want, tc.zone, notes)
		}
		// Every zone has its own state, also where two of them hold the same name.
		if left, err := Remaining(list, r.Records); err != nil || len(left) != len(list) {
			t.Error(name, left, err)
		}
	}
	for name, tc := range map[string]struct{ sheet, want string }{
		"servers of the zone": {"name,type,value\nexample.com,NS,ns9.dns.example", "the name servers of example.com. itself change at the DNS provider"},
		"alias of the zone":   {"name,type,value\nexample.com,CNAME,web.lab.test", "the zone itself cannot be an alias"},
		"other zone":          {"name,type,value\nwww.corp.example.,A,198.51.100.1", "is not in a zone of this site"},
		"beside an alias":     {"name,type,value\nwww.example.com,TXT,x", "An alias must stand alone"},
		"hidden zone":         {"name,type,value\n*.example.com,POLICY,block", "would hide names of your own zone example.com."},
	} {
		r := moreRules()
		r.Policy = policyZone
		if _, _, err := change(t, r, tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := moreRules()
	r.Unread = map[string]string{"example.com.": "Route 53 unavailable"}
	if _, _, err := change(t, r, "name,type,value\nshop.example.com,A,198.51.100.12"); err == nil || !strings.Contains(err.Error(), "the zone example.com. cannot be read now: Route 53 unavailable") {
		t.Error(err)
	}
	if _, _, err := change(t, r, "name,type,value\nshop,A,192.0.2.12"); err != nil {
		t.Error("one silent zone stops all others", err)
	}
	// The resolver may be told where a further zone lives.
	if _, _, err := change(t, r, "name,type,value\nexample.com,FORWARD,authority 192.0.2.10:5300"); err != nil {
		t.Error(err)
	}
}

// People forget the last dot. The name then lands in the zone of the site.
func TestCompletedNames(t *testing.T) {
	r := moreRules()
	steps, err := ReadRecordSheet("name,type,value\nwww.corp.example,A,192.0.2.7\nweb,A,192.0.2.8\nshop.example.com,A,192.0.2.9\nx.lab.test,A,192.0.2.9\ny.z.lab.test.,A,192.0.2.9\nold.fraud.example,POLICY,block\n*.wide,TXT,x\n_ldap._tcp,SRV,0 5 389 web.lab.test\n192.0.2.80,PTR,web.lab.test")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Completed(steps); len(got) != 1 || !strings.Contains(got[0], "www.corp.example is in no zone of this site, so it became www.corp.example.lab.test. Write a dot at the end of a complete name.") {
		t.Errorf("%q", got)
	}
}

func TestOneChangeInSeveralZones(t *testing.T) {
	r := moreRules()
	list, notes, err := change(t, r, "action,name,type,ttl,value\ndelete,www.example.com,CNAME,,\nset,portal.example.com,CNAME,300,portal.dev.lab.test\nset,portal.dev,A,60,192.0.2.92\nset,portal,CNAME,300,portal.example.com")
	if err != nil || len(list) != 4 {
		t.Fatal(list, notes, err)
	}
	parts := r.parts(list)
	if len(parts) != 3 || len(parts[0]) != 2 || parts[1][0].Zone != "dev.lab.test." || parts[2][0].Zone != "lab.test." {
		t.Fatal(parts)
	}
	// A wildcard of the same zone answers for the name that goes.
	want := r.Expected(list)
	if want[0].After == nil {
		if list[0].Type != "CNAME" {
			t.Error(want[0])
		}
	}
	gone, _, err := change(t, r, "action,name,type\ndelete,example.com,A")
	if err != nil || r.Expected(gone)[0].After != nil {
		t.Error("the wildcard answers for the zone itself", err)
	}
	r.Records = append(r.Records, SameSpelling([]Record{inZone("example.com.", set("old.example.com.", "A", 300, "198.51.100.13"))})...)
	gone, _, err = change(t, r, "action,name,type\ndelete,old.example.com,A")
	if err != nil {
		t.Fatal(err)
	}
	if x := r.Expected(gone)[0].After; x == nil || x.Values[0] != "198.51.100.11" {
		t.Error("the wildcard of the further zone was forgotten", x)
	}
	hosts, known := r.NameServers(nil, SetChange{Zone: "lab.test.", Name: "dev.lab.test.", Type: "DS"})
	if !slices.Equal(hosts, []string{"ns.dev.lab.test."}) || known["ns.dev.lab.test."][0] != "192.0.2.54" {
		t.Error(hosts, known)
	}
}

func TestExplainInFurtherZones(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	good := Reply{Status: "NOERROR", Values: []string{"198.51.100.11"}, TTL: 20}
	r := moreRules()
	r.Records = append(r.Records, setting(ForwardType, "example.com.", "authority 192.0.2.10:5300"))
	l := Look{Scope: r.Scope, Rules: r, Access: true, Resolver: good, Authority: good}
	out := l.Explain("any.example.com.", "A", "", now)
	for _, want := range []string{"The wildcard *.example.com. answers instead.", "For names below example.com. the resolver asks 192.0.2.10:5300.", "The authoritative server says the same."} {
		if !slices.ContainsFunc(out.Steps, func(s ExplainStep) bool { return strings.Contains(s.Text, want) }) {
			t.Errorf("no %q in %+v", want, out.Steps)
		}
	}
	// In the lower zone the name exists, although the upper one delegates it away.
	out = l.Explain("app.dev.lab.test.", "A", "", now)
	if !slices.ContainsFunc(out.Steps, func(s ExplainStep) bool { return strings.Contains(s.Text, "dev.lab.test. has 192.0.2.90 for it.") }) {
		t.Errorf("%+v", out.Steps)
	}
	l.Rules.Unread = map[string]string{"example.com.": "no answer"}
	out = l.Explain("any.example.com.", "A", "", now)
	if !slices.ContainsFunc(out.Steps, func(s ExplainStep) bool {
		return strings.Contains(s.Text, "example.com. could not be read. No answer.")
	}) {
		t.Errorf("%+v", out.Steps)
	}
}

// A name can lead to another zone of the same site. What is wrong there is as wrong
// as in its own zone.
func TestNamesThatLeadToAnotherZone(t *testing.T) {
	for name, x := range map[string]struct {
		sheet, want, note string
		homes             []string
	}{
		"mail to an alias":           {sheet: "name,type,value\n@,MX,10 www.example.com", want: "points to www.example.com., which is an alias"},
		"mail to nothing":            {sheet: "name,type,value\n@,MX,10 none.dev.lab.test", note: "points to none.dev.lab.test., which has no address"},
		"alias to nothing":           {sheet: "name,type,value\nx,CNAME,none.dev.lab.test", note: "points to none.dev.lab.test., which does not exist"},
		"alias to a lower zone":      {sheet: "name,type,value\nx,CNAME,app.dev.lab.test"},
		"circle over two zones":      {sheet: "name,type,value\nweb.lab.test,CNAME,www.example.com", want: "circle of aliases"},
		"server in the lower zone":   {sheet: "name,type,value\ndev,NS,ns3.dev.lab.test\nns3.dev,A,192.0.2.55"},
		"server without an address":  {sheet: "name,type,value\ndev,NS,ns3.dev.lab.test", want: "the name server ns3.dev.lab.test. has no address in dev.lab.test."},
		"lower zone at other people": {sheet: "name,type,value\ndev,NS,ns3.dev.lab.test\nns3.dev,A,192.0.2.55", homes: []string{"198.51.100.9:53"}, want: "zonectl writes this name only into dev.lab.test"},
		"copy in the zone above":     {sheet: "name,type,value\nns.dev,A,192.0.2.56", note: "lab.test. keeps its own copy of the address of ns.dev.lab.test., 192.0.2.54. zonectl does not change it there."},
		"copy that stays right":      {sheet: "name,type,ttl,value\nns.dev,A,90,192.0.2.54"},
	} {
		r := moreRules()
		if x.homes != nil {
			r.Homes["dev.lab.test."] = x.homes
		}
		if name == "circle over two zones" {
			// The name has addresses now, which the alias would replace.
			r.Records = slices.DeleteFunc(r.Records, func(x Record) bool { return x.Name == "web.lab.test." })
		}
		_, notes, err := change(t, r, x.sheet)
		text := strings.Join(notes, "\n")
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && (x.note == "" && (strings.Contains(text, "does not exist") || strings.Contains(text, "no address") || strings.Contains(text, "own copy")) || !strings.Contains(text, x.note)) {
			t.Errorf("%s: %q, want %q", name, notes, x.note)
		}
	}
	r := moreRules()
	gone, _, err := change(t, r, "action,name,type\ndelete,web,A")
	if err != nil || r.Blind(gone) != "" {
		t.Fatal(err, r.Blind(gone))
	}
	r.Unread = map[string]string{"example.com.": "silent"}
	if text := r.Blind(gone); text != "Records that lead to these names could stand in example.com., which cannot be read now." {
		t.Error(text)
	}
	if text := r.Blind([]SetChange{{Zone: "lab.test.", Name: "new.lab.test.", Type: "A", After: &SetState{}}}); text != "" {
		t.Error("a new name takes nothing away", text)
	}
}

// What nobody reads looks as if it were gone. A change must not count as done
// because its zone has left the configuration.
func TestZoneThatLeftTheConfiguration(t *testing.T) {
	r := moreRules()
	list, _, err := change(t, r, "action,name,type\ndelete,www.example.com,CNAME")
	if err != nil || r.Known(list) != nil {
		t.Fatal(err, r.Known(list))
	}
	r.More = r.More[1:]
	if err := r.Known(list); err == nil || !strings.Contains(err.Error(), "does not name the zone example.com. any more") {
		t.Error(err)
	}
	r.Policy = "rpz.lab.test."
	blocked := []SetChange{{Zone: "old.rpz.", Name: "x.old.rpz.", Type: PolicyType, Before: &SetState{Values: []string{"block"}}}}
	if err := r.Known(blocked); err == nil {
		t.Error("the policy zone is another one now")
	}
	r.Writes = func(typ string) bool { return typ != ForwardType }
	if err := r.Known([]SetChange{{Zone: AccessName, Name: "x.example.", Type: ForwardType}}); err == nil || !strings.Contains(err.Error(), "does not let zonectl change settings of the type FORWARD any more") {
		t.Error(err)
	}
}
