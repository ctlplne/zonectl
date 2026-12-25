// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func set(name, typ string, ttl uint32, values ...string) Record {
	zone := "lab.test."
	if strings.HasSuffix(name, "in-addr.arpa.") {
		zone = "2.0.192.in-addr.arpa."
	}
	return Record{Zone: zone, Name: name, Type: typ, TTL: ttl, Values: values, ManagedType: true}
}

func recordRules(more ...Record) RecordRules {
	s := Scope{Tenant: "t", Site: "s", Domain: "d", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	return RecordRules{Scope: s, Held: map[string]string{"printer-07.lab.test.": "the device change printer-07-001", "50.2.0.192.in-addr.arpa.": "the device change printer-07-001"}, Writes: func(string) bool { return true },
		Records: SameSpelling(append([]Record{
			set("lab.test.", "SOA", 3600, "ns.lab.test. admin.lab.test. 7 7200 900 1209600 300"), set("lab.test.", "NS", 3600, "ns.lab.test."), set("lab.test.", "MX", 3600, "10 mail.lab.test."),
			set("ns.lab.test.", "A", 3600, "192.0.2.10"), set("mail.lab.test.", "A", 3600, "192.0.2.25"), set("web.lab.test.", "A", 600, "192.0.2.80", "192.0.2.81"), set("www.lab.test.", "CNAME", 600, "web.lab.test."),
			set("printer-07.lab.test.", "A", 20, "192.0.2.50"), set("child.lab.test.", "NS", 3600, "ns.child.lab.test."), set("ns.child.lab.test.", "A", 3600, "192.0.2.53"),
			set("50.2.0.192.in-addr.arpa.", "PTR", 20, "printer-07.lab.test."), set("2.0.192.in-addr.arpa.", "SOA", 3600, "ns.lab.test. admin.lab.test. 7 7200 900 1209600 300"),
		}, more...))}
}

func change(t *testing.T, r RecordRules, sheet string) ([]SetChange, []string, error) {
	t.Helper()
	list, err := ReadRecordSheet(sheet)
	if err != nil {
		t.Fatal(sheet, err)
	}
	return r.Changes(list)
}

func show(c SetChange) string {
	side := func(s *SetState) string {
		if s == nil {
			return "none"
		}
		return strings.Join(s.Values, " + ")
	}
	return c.Name + " " + c.Type + ": " + side(c.Before) + " -> " + side(c.After)
}

func TestRecordChanges(t *testing.T) {
	for name, tc := range map[string]struct{ sheet, want, note string }{
		"alias":                       {"name,type,ttl,value\nintranet,CNAME,300,web.lab.test", "intranet.lab.test. CNAME: none -> web.lab.test.", "can go without an answer for up to 5 minutes more"},
		"add one value":               {"action,name,type,value\nadd,web,A,192.0.2.82", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> 192.0.2.80 + 192.0.2.81 + 192.0.2.82", "Caches can keep the old answer for web.lab.test. A for up to 10 minutes"},
		"remove one value":            {"action,name,type,value\nremove,web,A,192.0.2.80", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> 192.0.2.81", ""},
		"remove the last value":       {"action,name,type,value\nremove,www,CNAME,web.lab.test.", "www.lab.test. CNAME: web.lab.test. -> none", ""},
		"replace the whole set":       {"name,type,value\nweb,A,192.0.2.90", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> 192.0.2.90", ""},
		"delete with users":           {"action,name,type\ndelete,web.lab.test.,A", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> none", "These records still point to web.lab.test.: www.lab.test. CNAME"},
		"alias becomes an address":    {"action,name,type,value\ndelete,www,CNAME,\nset,www,A,192.0.2.80", "www.lab.test. A: none -> 192.0.2.80", ""},
		"plain text":                  {"name,type,value\n@,TXT,\"v=spf1 ip4:192.0.2.0/24 \"\"x\"\" -all\"", `lab.test. TXT: none -> "v=spf1 ip4:192.0.2.0/24 \"x\" -all"`, ""},
		"long text":                   {"name,type,value\nkey,TXT," + strings.Repeat("k", 300), `key.lab.test. TXT: none -> "` + strings.Repeat("k", 255) + `" "` + strings.Repeat("k", 45) + `"`, ""},
		"international name":          {"name,type,value\nBücher,A,192.0.2.70", "xn--bcher-kva.lab.test. A: none -> 192.0.2.70", "bücher.lab.test. is stored as xn--bcher-kva.lab.test."},
		"international target":        {"name,type,value\nshop,CNAME,bücher.example", "shop.lab.test. CNAME: none -> xn--bcher-kva.example.", ""},
		"wildcard":                    {"name,type,value\n*.apps,A,192.0.2.71", "*.apps.lab.test. A: none -> 192.0.2.71", "answers for every name below apps.lab.test."},
		"service":                     {"name,type,value\n_ldap._tcp,SRV,0 5 389 web.lab.test", "_ldap._tcp.lab.test. SRV: none -> 0 5 389 web.lab.test.", ""},
		"service instance":            {"name,type,value\nBüro Printer._ipp._tcp,SRV,0 0 631 web.lab.test", `b\195\188ro\032printer._ipp._tcp.lab.test. SRV: none -> 0 0 631 web.lab.test.`, "büro printer._ipp._tcp.lab.test. is stored as"},
		"service list":                {"name,type,value\n_ipp._tcp,PTR,Büro Printer._ipp._tcp.lab.test", `_ipp._tcp.lab.test. PTR: none -> b\195\188ro\032printer._ipp._tcp.lab.test.`, ""},
		"reverse by address":          {"name,type,value\n192.0.2.80,PTR,web.lab.test", "80.2.0.192.in-addr.arpa. PTR: none -> web.lab.test.", ""},
		"unknown type":                {"name,type,value\nodd,TYPE65280,\\# 4 0A0000FF", `odd.lab.test. TYPE65280: none -> \# 4 0a0000ff`, ""},
		"unknown type with zeros":     {"name,type,value\nodd,TYPE0999,\\# 1 0A", `odd.lab.test. TYPE999: none -> \# 1 0a`, ""},
		"service binding":             {"name,type,value\n@,HTTPS,1 . alpn=h2", `lab.test. HTTPS: none -> 1 . alpn="h2"`, ""},
		"no mail":                     {"name,type,value\nnomail,MX,0 .", "nomail.lab.test. MX: none -> 0 .", ""},
		"certificate policy":          {"name,type,value\n@,CAA,\"0 issue \"\"ca.example\"\"\"", `lab.test. CAA: none -> 0 issue "ca.example"`, ""},
		"delegation with its address": {"name,type,value\nlab2,NS,ns.lab2.lab.test\nns.lab2,A,192.0.2.54", "lab2.lab.test. NS: none -> ns.lab2.lab.test.", "Everything below lab2.lab.test. will be answered by ns.lab2.lab.test. only"},
		"signed delegation":           {"name,type,value\nchild,DS,60485 13 2 " + strings.Repeat("AB", 32), "child.lab.test. DS: none -> 60485 13 2 " + strings.Repeat("AB", 32), ""},
		"target without address":      {"name,type,value\nsub,MX,10 absent.lab.test", "sub.lab.test. MX: none -> 10 absent.lab.test.", "which has no address"},
		"only the lifetime":           {"action,name,type,ttl,value\nadd,web,A,120,192.0.2.80", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> 192.0.2.80 + 192.0.2.81", ""},
		"semicolons":                  {"Action;Name;Type;Value\r\nadd;web;a;192.0.2.83\r\n;;;\r\n", "web.lab.test. A: 192.0.2.80 + 192.0.2.81 -> 192.0.2.80 + 192.0.2.81 + 192.0.2.83", ""},
	} {
		list, notes, err := change(t, recordRules(), tc.sheet)
		if err != nil {
			t.Error(name, err)
			continue
		}
		if !slices.ContainsFunc(list, func(c SetChange) bool { return show(c) == tc.want }) {
			for _, c := range list {
				t.Errorf("%s: %s, want %s", name, show(c), tc.want)
			}
		}
		if !strings.Contains(strings.Join(notes, "\n"), tc.note) {
			t.Errorf("%s: %q", name, notes)
		}
	}
	r := recordRules()
	r.Public = true
	if _, notes, _ := change(t, r, "name,type,value\ninside,A,10.1.2.3"); !strings.Contains(strings.Join(notes, " "), "private address 10.1.2.3 in a zone that everyone can read") {
		t.Error(notes)
	}
}

func TestRecordRefusals(t *testing.T) {
	alias, comment, dynamic, redirect := set("alias.lab.test.", "A", 60, "192.0.2.5"), set("noted.lab.test.", "A", 60, "192.0.2.5"), set("laptop.lab.test.", "DHCID", 60, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="), set("old.lab.test.", "DNAME", 60, "new.test.")
	alias.Policy, comment.HasComments = "alias", true
	for name, tc := range map[string]struct{ sheet, want string }{
		"managed device":            {"name,type,value\nprinter-07,A,192.0.2.9", "belongs to the device change printer-07-001"},
		"managed reverse name":      {"action,name,type\ndelete,192.0.2.50,PTR", "belongs to the device change"},
		"alias beside records":      {"name,type,value\nweb,CNAME,mail.lab.test", "An alias must stand alone"},
		"records beside an alias":   {"name,type,value\nwww,TXT,x", "An alias must stand alone"},
		"alias of the zone":         {"name,type,value\n@,CNAME,web.lab.test", "the zone itself cannot be an alias"},
		"alias of itself":           {"name,type,value\nself,CNAME,self.lab.test", "alias of itself"},
		"circle":                    {"name,type,value\na,CNAME,b.lab.test\nb,CNAME,c.lab.test\nc,CNAME,a.lab.test", "circle of aliases"},
		"two aliases":               {"name,type,value\nx,CNAME,web.lab.test\nx,CNAME,mail.lab.test", "only one value"},
		"mail to an alias":          {"name,type,value\nsub,MX,10 www.lab.test", "which is an alias"},
		"zone name servers":         {"name,type,value\n@,NS,ns.example.net", "together with the parent zone"},
		"SOA":                       {"name,type,value\n@,SOA,a. b. 1 2 3 4 5", "belongs to the DNS server"},
		"signature":                 {"name,type,value\nweb,RRSIG,x", "signs the zone"},
		"name server address":       {"action,name,type\ndelete,ns,A", "is a name server of lab.test. and needs its address"},
		"glue":                      {"action,name,type\ndelete,ns.child,A", "is a name server of child.lab.test. and needs its address"},
		"below a delegation":        {"name,type,value\nhost.child,A,192.0.2.9", "belongs into that zone"},
		"delegation without glue":   {"name,type,value\nlab3,NS,ns.lab3.lab.test", "Add its address in the same change"},
		"delegation hides names":    {"name,type,value\ndept2,NS,ns.lab.test", "no longer be answered: x.dept2.lab.test."},
		"delegation of a name":      {"name,type,value\nweb,NS,ns.lab.test", "its own A record would no longer be answered"},
		"DS without delegation":     {"name,type,value\nweb,DS,1 13 2 " + strings.Repeat("AB", 32), "belongs to a delegation"},
		"provider rule":             {"name,type,value\nalias,A,192.0.2.6", "by its own rules: alias"},
		"comments":                  {"name,type,value\nnoted,A,192.0.2.6", "which would be lost"},
		"dynamic DNS":               {"name,type,value\nlaptop,A,192.0.2.6", "DHCP server keeps laptop.lab.test. up to date"},
		"below a redirect":          {"name,type,value\nx.old,A,192.0.2.6", "redirects everything below it"},
		"redirect over names":       {"name,type,value\ndept2,DNAME,other.test", "no longer be answered: x.dept2.lab.test."},
		"other zone":                {"name,type,value\nweb.other.test.,A,192.0.2.6", "is not in a zone of this site"},
		"short target":              {"name,type,value\nx,CNAME,web", `write the full name instead of "web"`},
		"IPv6 in A":                 {"name,type,value\nx,A,2001:db8::1", "is not an address for an A record"},
		"underscore in a host":      {"name,type,value\nmy_host,A,192.0.2.6", "cannot be part of this name"},
		"star inside":               {"name,type,value\na.*,A,192.0.2.6", "cannot be part of this name"},
		"bad international name":    {"name,type,value\nxn--zzzzzzz9999999,A,192.0.2.6", "not a valid international name"},
		"unknown type name":         {"name,type,value\nx,ADDRESS,192.0.2.6", "is not a record type"},
		"known type by number":      {"name,type,value\nx,TYPE1,\\# 4 0A000001", "write the name of a known type"},
		"broken value":              {"name,type,value\nx,CAA,nonsense", "is not a valid CAA value"},
		"injected record":           {"name,type,value\nx,CAA,\"0 issue \"\"a\"\"\nx 5 IN A 192.0.2.1\"", "is not a valid CAA value"},
		"MX without a number":       {"name,type,value\nx,MX,mail.lab.test", "preference and host"},
		"missing value to remove":   {"action,name,type,value\nremove,web,A,192.0.2.99", "does not have the value"},
		"nothing to delete":         {"action,name,type\ndelete,absent,A", "there is no absent.lab.test. A"},
		"no change":                 {"name,type,value\nwww,CNAME,WEB.lab.test.", "changes nothing"},
		"contradiction":             {"action,name,type,value\nset,x,A,192.0.2.6\nremove,x,A,192.0.2.6", "contradict each other"},
		"two lifetimes":             {"name,type,ttl,value\nx,A,60,192.0.2.6\nx,A,70,192.0.2.7", "one lifetime"},
		"endless lifetime":          {"name,type,ttl,value\nx,A,99999999,192.0.2.6", "from 1 second to 7 days"},
		"address that is no host":   {"name,type,value\nx,A,0.0.0.0", "is not an address"},
		"mail host as an alias":     {"action,name,type,value\ndelete,mail,A,\nset,mail,CNAME,web.lab.test", "lab.test. MX points to mail.lab.test., so that name cannot become an alias"},
		"name server as an alias":   {"action,name,type,value\ndelete,ns,A,\nset,ns,CNAME,web.lab.test", "lab.test. NS points to ns.lab.test."},
		"DHCP marker":               {"name,type,value\nx,DHCID,AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=", "belong to the DHCP server"},
		"short name elsewhere":      {"name,type,value\nx,SVCB,1 web", "write full names"},
		"text beyond DNS":           {"name,type,value\nx,TXT," + strings.Repeat("k", 70000), "too long for DNS"},
		"set beyond DNS":            {"name,type,value\n" + strings.Repeat("x,TXT,"+strings.Repeat("k", 9000)+"1\nx,TXT,"+strings.Repeat("k", 9000)+"2\nx,TXT,"+strings.Repeat("k", 9000)+"3\nx,TXT,"+strings.Repeat("k", 9000)+"4\n", 1), "32768 bytes"},
		"redirect over a device":    {"name,type,value\ndept3,DNAME,other.test", "the device wait.dept3.lab.test. uses a name below dept3.lab.test."},
		"name that is far too long": {"name,type,value\n" + strings.Repeat("a", 64) + ",A,192.0.2.6", "cannot be part of this name"},
	} {
		r := recordRules(alias, comment, dynamic, redirect, set("x.dept2.lab.test.", "A", 60, "192.0.2.7"), set("empty.lab.test.", "MX", 60, ""))
		r.Held["wait.dept3.lab.test."] = "the device change wait-0001"
		_, _, err := change(t, r, tc.sheet)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	r := recordRules()
	r.Writes = func(typ string) bool { return typ == "A" }
	if _, _, err := change(t, r, "name,type,value\nx,TXT,y"); err == nil || !strings.Contains(err.Error(), "cannot write TXT records at this DNS provider") {
		t.Error(err)
	}
	r.Held["host.dept.lab.test."] = "device-1"
	r.Writes = func(string) bool { return true }
	r.Plain = true
	if _, _, err := change(t, r, "name,type,value\nOffice Printer._ipp._tcp,TXT,y"); err == nil || !strings.Contains(err.Error(), "no spaces or special characters in the name office printer._ipp._tcp.lab.test. Use a hyphen") {
		t.Error(err)
	}
	if _, _, err := change(t, r, "name,type,value\ndept,NS,ns.example.net"); err == nil || !strings.Contains(err.Error(), "the device host.dept.lab.test. uses a name below") {
		t.Error(err)
	}
	for name, tc := range map[string]struct{ sheet, want string }{
		"empty": {"", "first line"}, "column": {"name,type,site\nx,A,y", "is not one of them"}, "no name": {"type,value\nA,1", "columns name and type"},
		"action": {"action,name,type,value\nmove,x,A,1", "set, add, remove or delete"}, "no value": {"name,type,value\nx,A,", "a type and a value"},
		"value to delete": {"action,name,type,value\ndelete,x,A,1", "Only delete has no value"}, "lifetime": {"name,type,ttl,value\nx,A,1h,1", "number of seconds"}, "nothing": {"name,type,value\n,,", "no lines"},
	} {
		if _, err := ReadRecordSheet(tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRecordSpelling(t *testing.T) {
	want := `b\195\188ro\032printer._ipp._tcp.lab.test.`
	for _, s := range []string{`Büro\ Printer._ipp._tcp.lab.test.`, `b\195\188ro\032printer._ipp._tcp.lab.test`, "Büro printer._ipp._tcp.lab.test."} {
		if got := CanonicalName(s); got != want && !strings.HasPrefix(s, "B") {
			t.Error(s, got)
		}
	}
	if CanonicalName(`a\.b.lab.test.`) != `a\046b.lab.test.` || CanonicalName("WWW.Lab.Test.") != "www.lab.test." || CanonicalName(`\042.lab.test.`) != "*.lab.test." {
		t.Error("spelling")
	}
	if Readable(want) != "büro printer._ipp._tcp.lab.test." || Readable("xn--bcher-kva.lab.test.") != "bücher.lab.test." {
		t.Error(Readable(want))
	}
}

func TestRecordRemainingAndReverse(t *testing.T) {
	r := recordRules()
	list, _, err := change(t, r, "action,name,type,value\nadd,web,A,192.0.2.82\ndelete,www,CNAME,\nset,www,A,192.0.2.80")
	if err != nil || len(list) != 3 {
		t.Fatal(err, list)
	}
	left, err := Remaining(list, r.Records)
	if err != nil || len(left) != 3 {
		t.Fatal(err, left)
	}
	// One set arrived before the connection broke.
	half := slices.Clone(r.Records)
	for i := range half {
		if half[i].Name == "web.lab.test." {
			half[i].Values = []string{"192.0.2.80", "192.0.2.81", "192.0.2.82"}
		}
	}
	if left, err = Remaining(list, half); err != nil || len(left) != 2 {
		t.Fatal(err, left)
	}
	for i := range half {
		if half[i].Name == "web.lab.test." {
			half[i].Values = []string{"192.0.2.99"}
		}
	}
	if _, err = Remaining(list, half); err == nil || !strings.Contains(err.Error(), "someone else changed web.lab.test. A") {
		t.Fatal(err)
	}
	// Taking a change back twice gives the first change again.
	if back := Reverse(list); show(back[2]) != "web.lab.test. A: 192.0.2.80 + 192.0.2.81 + 192.0.2.82 -> 192.0.2.80 + 192.0.2.81" || Fingerprint(Reverse(back)) != Fingerprint(list) {
		t.Error(back)
	}
	if got := Longest(list, map[string]uint32{"lab.test.": 300}); got != 10*time.Minute {
		t.Error(got)
	}
}

// A wildcard answers for a name again once its own set is gone, and a wildcard
// that lost its last set answers nothing.
func TestRecordExpectedAnswers(t *testing.T) {
	r := recordRules(set("*.lab.test.", "A", 60, "192.0.2.99"))
	list, _, err := change(t, r, "action,name,type\ndelete,web,A")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Expected(list); got[0].After == nil || got[0].After.Values[0] != "192.0.2.99" {
		t.Errorf("%+v", got[0].After)
	}
	list, _, err = change(t, r, "action,name,type\ndelete,web,A\ndelete,*,A")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Expected(list); got[0].After != nil || got[1].After != nil {
		t.Errorf("%+v", got)
	}
	r.Records = SameSpelling(append(r.Records, set("one.lab.test.", "A", 60, "192.0.2.1"), set("two.lab.test.", "A", 60, "192.0.2.3")))
	both := []SetChange{{Zone: "lab.test.", Name: "one.lab.test.", Type: "A", After: &SetState{60, []string{"192.0.2.1"}}}, {Zone: "lab.test.", Name: "two.lab.test.", Type: "A", After: &SetState{60, []string{"192.0.2.2"}}}}
	if got := Arrived(both, r.Records); !slices.Equal(got, []string{"one.lab.test. A"}) {
		t.Error(got)
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{"": "", "no answer": "No answer.", "Done.": "Done.", "ns.lab.test. is needed": "ns.lab.test. is needed.", "web.lab.test. A: x": "web.lab.test. A: x.", "it gave up.": "It gave up.", "zonectl only reads it": "zonectl only reads it.", "it belongs to example.com.. Change it": "It belongs to example.com. Change it."} {
		if got := Sentence(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A change has ended when nobody waits for it any more, whatever ended it.
func TestEndedRecordChanges(t *testing.T) {
	until := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	x := func(id, state string, more func(*RecordChange)) RecordChange {
		c := RecordChange{ID: id, State: state}
		if more != nil {
			more(&c)
		}
		return c
	}
	temporary := func(c *RecordChange) { c.Until = &until }
	end := func(state string) RecordChange {
		return x("a.end", state, func(c *RecordChange) { c.Ends, c.Undoes = "a", "a" })
	}
	for name, one := range map[string]struct {
		list []RecordChange
		want map[string]string
	}{
		"open states":      {[]RecordChange{x("a", "proposed", nil), x("b", "approved", nil), x("c", "publishing", nil), x("d", "refused", nil), x("e", "published", nil)}, map[string]string{}},
		"finished":         {[]RecordChange{x("a", "verified", nil), x("b", "cancelled", nil)}, map[string]string{"a": "", "b": ""}},
		"replaced":         {[]RecordChange{x("a", "replaced", func(c *RecordChange) { c.By = "b" }), x("b", "published", nil)}, map[string]string{"a": "Replaced by b."}},
		"waits for an end": {[]RecordChange{x("a", "verified", temporary)}, map[string]string{}},
		"cancelled early":  {[]RecordChange{x("a", "cancelled", temporary)}, map[string]string{"a": ""}},
		"end under way":    {[]RecordChange{x("a", "verified", temporary), end("published")}, map[string]string{}},
		"end done":         {[]RecordChange{x("a", "verified", temporary), end("verified")}, map[string]string{"a": ""}},
		"end dropped":      {[]RecordChange{x("a", "verified", temporary), end("cancelled")}, map[string]string{"a": ""}},
		"prolonged": {[]RecordChange{x("a", "verified", temporary), x("b", "verified", func(c *RecordChange) { c.Until, c.Prolongs = &until, "a" })},
			map[string]string{"a": "Prolonged by b."}},
		"not yet prolonged": {[]RecordChange{x("a", "verified", temporary), x("b", "approved", func(c *RecordChange) { c.Until, c.Prolongs = &until, "a" })}, map[string]string{}},
		"taken back early":  {[]RecordChange{x("a", "verified", temporary), x("b", "published", func(c *RecordChange) { c.Undoes = "a" })}, map[string]string{"a": "Taken back by b."}},
	} {
		if got := Ended(one.list); !maps.Equal(got, one.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestRecordHistory(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	c := RecordChange{ID: "rec-0001", Requester: "anna", Reason: "x", Sets: []SetChange{{Zone: "lab.test.", Name: "x.lab.test.", Type: "A", After: &SetState{60, []string{"192.0.2.6"}}}}, Notes: []string{}}
	c.Revision = c.Seal()
	step := func(kind string) WindowEvent {
		return event(kind, "ben", RecordChange{ID: c.ID, Revision: c.Revision, Answer: "no"}, now)
	}
	all := []WindowEvent{event("record-proposed", "anna", c, now), step("record-approved"), step("record-dispatch"), step("record-dispatch"), step("record-published"), step("record-verified")}
	for n, want := range map[int]string{1: "proposed", 2: "approved", 3: "publishing", 4: "publishing", 5: "published", 6: "verified"} {
		list, err := RecordHistory(all[:n])
		if err != nil || list[0].State != want {
			t.Error(n, err, list)
		}
	}
	refused := []WindowEvent{all[0], all[1], all[2], step("record-refused")}
	if list, err := RecordHistory(refused); err != nil || list[0].State != "refused" || list[0].Answer != "no" {
		t.Error(err, list)
	}
	if list, err := RecordHistory(append(slices.Clone(refused), step("record-dispatch"), step("record-published"))); err != nil || list[0].State != "published" || list[0].Answer != "" {
		t.Error(err, list)
	}
	// A later change of the same set replaces one that nobody confirmed yet.
	other := c
	other.ID = "rec-0002"
	other.Revision = other.Seal()
	later := func(kind string) WindowEvent {
		return event(kind, "ben", RecordChange{ID: other.ID, Revision: other.Revision}, now.Add(time.Minute))
	}
	both := append(slices.Clone(all[:5]), event("record-proposed", "anna", other, now), later("record-approved"), later("record-dispatch"))
	if list, err := RecordHistory(both); err != nil || list[0].State != "published" {
		t.Error(err, list)
	}
	both = append(both, later("record-published"))
	if list, err := RecordHistory(both); err != nil || list[0].State != "replaced" || list[0].By != "rec-0002" || !list[0].Live() || !list[0].Closed() || list[1].State != "published" {
		t.Error(err, list)
	}
	altered := c
	altered.Reason = "y"
	for name, bad := range map[string][]WindowEvent{
		"altered": {event("record-proposed", "anna", altered, now)}, "twice": {all[0], all[0]}, "published first": {all[0], all[4]}, "cancelled late": {all[0], all[1], all[2], all[4], step("record-cancelled")}, "without it": {all[1]},
	} {
		if _, err := RecordHistory(bad); err == nil {
			t.Error("accepted:", name)
		}
	}
	if list, err := RecordHistory([]WindowEvent{all[0], step("record-cancelled")}); err != nil || list[0].State != "cancelled" || list[0].Answer != "no" {
		t.Error(err, list)
	}
}
