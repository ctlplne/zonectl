// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const policyZone = "policy.test."

func ruleSet(name, typ string, values ...string) Record {
	return Record{Zone: policyZone, Name: name + "." + policyZone, Type: typ, TTL: 60, Values: values}
}

// policyRules is a site whose resolver blocks a few names and serves its own
// networks.
func policyRules() RecordRules {
	r := recordRules()
	r.Policy = policyZone
	zone := []Record{{Zone: policyZone, Name: policyZone, Type: "SOA", TTL: 60, Values: []string{"ns.test. host.test. 5 30 10 3600 60"}},
		ruleSet("ads.example", "CNAME", "."), ruleSet("*.ads.example", "CNAME", "."), ruleSet("shop.ads.example", "CNAME", "rpz-passthru."), ruleSet("quiet.example", "CNAME", "*."),
		ruleSet("walled.example", "A", "192.0.2.80"), ruleSet("walled.example", "AAAA", "2001:db8::80"), ruleSet("moved.example", "CNAME", "Web.lab.test."), ruleSet("gone.example", "CNAME", "rpz-drop."),
		ruleSet("32.9.2.0.192.rpz-ip", "CNAME", "."), ruleSet("text.example", "TXT", `"note"`)}
	r.Records = append(r.Records, PolicyRules(policyZone, SameSpelling(zone))...)
	r.Records = append(r.Records, Record{Zone: AccessName, Name: AccessName, Type: AccessType, Values: []string{"127.0.0.0/8", "192.0.2.0/24"}})
	return r
}

func TestPolicyRulesAndRecords(t *testing.T) {
	r := policyRules()
	want := map[string]string{"ads.example": "block", "*.ads.example": "block", "shop.ads.example": "allow", "quiet.example": "empty", "walled.example": "redirect 192.0.2.80 redirect 2001:db8::80", "moved.example": "redirect web.lab.test.", "gone.example": "drop"}
	for name, rule := range want {
		x := r.sets()[name+"."+policyZone][PolicyType]
		if x == nil || strings.Join(x.Values, " ") != rule || x.Policy != "" {
			t.Errorf("%s: %+v", name, x)
		}
	}
	for _, name := range []string{"32.9.2.0.192.rpz-ip", "text.example"} {
		if x := r.sets()[name+"."+policyZone][PolicyType]; x == nil || x.Policy == "" {
			t.Errorf("%s can be changed: %+v", name, x)
		}
	}
	// A redirect to addresses becomes a block, and comes back.
	list, _, err := change(t, r, "name,type,value\nwalled.example,POLICY,block")
	if err != nil {
		t.Fatal(err)
	}
	sets := PolicyRecords(list[0])
	if len(sets) != 3 || sets[0].Type != "A" || sets[0].After != nil || sets[1].Type != "AAAA" || sets[2].Type != "CNAME" || sets[2].After.Values[0] != "." || sets[2].Before != nil {
		t.Fatalf("%+v", sets)
	}
	back := PolicyRecords(Reverse(list)[0])
	if len(back) != 3 || back[0].Type != "CNAME" || back[0].After != nil || back[1].After.Values[0] != "192.0.2.80" || back[2].After.Values[0] != "2001:db8::80" {
		t.Fatalf("%+v", back)
	}
	for name, rule := range map[string]string{"ads.example.": "ads.example", "x.y.ads.example.": "*.ads.example", "shop.ads.example.": "shop.ads.example", "x.shop.ads.example.": "*.ads.example", "example.": "", "notads.example.": ""} {
		got, ok := RuleFor(policyZone, r.Records, name)
		if ok != (rule != "") || ok && got.Name != rule+"."+policyZone {
			t.Errorf("%s: %s", name, got.Name)
		}
	}
	if r.Refresh() != 30*time.Second {
		t.Error(r.Refresh())
	}
}

func TestPolicyAndAccessChanges(t *testing.T) {
	for name, tc := range map[string]struct{ sheet, want string }{
		"block one name":       {"name,type,value\nfraud.example,POLICY,block", "Names below fraud.example are not covered. Add *.fraud.example for them."},
		"block all below":      {"name,type,value\n*.fraud.example,POLICY,block", "The rule does not cover fraud.example itself."},
		"closer rule stays":    {"name,type,value\n*.ads.example,POLICY,empty", "Closer rules win and stay: shop.ads.example (allow)."},
		"allow an exception":   {"name,type,value\nnews.ads.example,POLICY,allow", "For news.ads.example, clients get the real answer."},
		"allow an own name":    {"name,type,value\nweb.lab.test,POLICY,allow", "clients get the real answer"},
		"end a block":          {"action,name,type\ndelete,quiet.example,POLICY", "No rule covers quiet.example any more"},
		"wider rule follows":   {"action,name,type\ndelete,shop.ads.example,POLICY", "The rule for *.ads.example then decides about shop.ads.example: clients learn that the name does not exist."},
		"redirect":             {"name,type,value\nfraud.example,POLICY,redirect 192.0.2.80\nfraud.example,POLICY,redirect 2001:db8::80", "clients are sent to 192.0.2.80, 2001:db8::80"},
		"whole top":            {"name,type,value\n*.zip,POLICY,block", "This covers every name below zip."},
		"name in the zone":     {"name,type,value\nfraud.example.policy.test,POLICY,block", "Names below fraud.example are not covered"},
		"allow a network":      {"action,name,type,value\nadd,resolver,ACCESS,198.51.100.0/24", "198.51.100.0/24 is a public network."},
		"allow a private one":  {"action,name,type,value\nadd,resolver,ACCESS,10.20.0.0/16", "10.20.0.0/16 can ask the resolver."},
		"remove a network":     {"action,name,type,value\nremove,resolver,ACCESS,127.0.0.0/8", "127.0.0.0/8 can no longer ask the resolver."},
		"inside a wider one":   {"action,name,type,value\nadd,resolver,ACCESS,192.0.2.64/26", "192.0.2.64/26 is part of a wider network in the list already."},
		"replaced by a wider":  {"action,name,type,value\nadd,resolver,ACCESS,192.0.0.0/16\nremove,resolver,ACCESS,192.0.2.0/24", "192.0.2.0/24 stays allowed through a wider network in the list."},
		"both kinds at a time": {"name,type,value\nfraud.example,POLICY,block\nintranet,CNAME,web.lab.test", "For fraud.example, clients learn that the name does not exist."},
	} {
		list, notes, err := change(t, policyRules(), tc.sheet)
		if err != nil || len(list) == 0 || !slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, tc.want) }) {
			t.Errorf("%s: %v %q", name, err, notes)
		}
	}
	for name, tc := range map[string]struct{ sheet, want string }{
		"own zone":          {"name,type,value\nweb.lab.test,POLICY,block", "would hide names of your own zone lab.test."},
		"above the zone":    {"name,type,value\n*.test,POLICY,block", "would hide names of your own zone lab.test."},
		"reverse zone":      {"name,type,value\n*.in-addr.arpa,POLICY,empty", "would hide names of your own zone 2.0.192.in-addr.arpa."},
		"unknown rule":      {"name,type,value\nfraud.example,POLICY,refuse", "a rule is block, empty, allow, drop, tcp, or redirect"},
		"two rules":         {"name,type,value\nfraud.example,POLICY,block\nfraud.example,POLICY,allow", "can have several values only if all of them are addresses"},
		"rule and address":  {"name,type,value\nfraud.example,POLICY,block\nfraud.example,POLICY,redirect 192.0.2.80", "can have several values only if"},
		"address rule":      {"action,name,type\ndelete,32.9.2.0.192.rpz-ip,POLICY", "a rule about addresses"},
		"own data":          {"name,type,value\ntext.example,POLICY,block", "is own TXT data"},
		"short goal":        {"name,type,value\nfraud.example,POLICY,redirect web", "write the full name"},
		"everyone":          {"action,name,type,value\nadd,resolver,ACCESS,0.0.0.0/0", "would open the resolver to strangers"},
		"everyone by IPv6":  {"action,name,type,value\nadd,resolver,ACCESS,::/0", "would open the resolver to strangers"},
		"own devices":       {"action,name,type,value\nremove,resolver,ACCESS,192.0.2.0/24", "would lose their resolver"},
		"no list":           {"action,name,type\ndelete,resolver,ACCESS", "needs at least one network"},
		"host bits":         {"action,name,type,value\nadd,resolver,ACCESS,10.1.2.3/8", "write the first address of the network"},
		"another access":    {"action,name,type,value\nadd,web,ACCESS,10.0.0.0/8", "the name for ACCESS is resolver"},
		"no DNS name there": {"name,type,value\nresolver.,A,192.0.2.9", "is not in a zone of this site"},
	} {
		if _, _, err := change(t, policyRules(), tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := change(t, recordRules(), "name,type,value\nfraud.example,POLICY,block"); err == nil || !strings.Contains(err.Error(), "no response policy zone") {
		t.Error(err)
	}
}

// What decides about a name can be a wider rule, before a change and after it.
func TestWhatDecidesAboutAName(t *testing.T) {
	r := policyRules()
	side := func(s *SetState) string {
		if s == nil {
			return "real"
		}
		return strings.Join(s.Values, " ")
	}
	for sheet, want := range map[string]string{
		"name,type,value\nnews.ads.example,POLICY,allow":           "block > real",
		"action,name,type\ndelete,shop.ads.example,POLICY":         "real > block",
		"action,name,type\ndelete,quiet.example,POLICY":            "empty > real",
		"name,type,value\nfraud.example,POLICY,block":              "real > block",
		"name,type,value\nads.example,POLICY,redirect 192.0.2.80":  "block > redirect 192.0.2.80",
		"name,type,value\n*.fraud.example,POLICY,empty":            "real > empty",
		"name,type,value\nweb.lab.test,POLICY,allow":               "real > real",
		"action,name,type\ndelete,*.ads.example,POLICY":            "block > real",
		"name,type,value\ndeep.shop.ads.example,POLICY,allow":      "block > real",
		"name,type,value\n*.shop.ads.example,POLICY,redirect a.b.": "block > redirect a.b.",
	} {
		list, _, err := change(t, r, sheet)
		if err != nil {
			t.Fatal(sheet, err)
		}
		if got := r.Decide(list, false)[0]; side(got.Before)+" > "+side(got.After) != want {
			t.Errorf("%q: %s > %s, want %s", sheet, side(got.Before), side(got.After), want)
		}
		// The same once the zone has the change.
		done := r
		done.Records = nil
		for _, sets := range r.after(list) {
			for _, x := range sets {
				done.Records = append(done.Records, *x)
			}
		}
		if got := done.Decide(list, true)[0]; side(got.Before)+" > "+side(got.After) != want {
			t.Errorf("published %q: %s > %s, want %s", sheet, side(got.Before), side(got.After), want)
		}
	}
}

func TestTemporaryChanges(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	c := RecordChange{ID: "rec-0001", Requester: "anna", Reason: "x", Until: &until, Notes: []string{}, Sets: []SetChange{{Zone: policyZone, Name: "fraud.example." + policyZone, Type: PolicyType, After: &SetState{60, []string{"allow"}}}}}
	c.Revision = c.Seal()
	step := func(kind string, x RecordChange) WindowEvent {
		return event(kind, "ben", RecordChange{ID: x.ID, Revision: x.Revision}, now)
	}
	live := []WindowEvent{event("record-proposed", "anna", c, now), step("record-approved", c), step("record-published", c), step("record-verified", c)}
	list, err := RecordHistory(live)
	if err != nil || len(Temporary(list)) != 1 {
		t.Fatal(err, list)
	}
	end := c.End()
	done := append(slices.Clone(live), event("record-proposed", "system", end, until))
	list, err = RecordHistory(done)
	if err != nil || list[1].State != "approved" || list[1].Approver != "ben" || list[1].Sets[0].After != nil || len(Temporary(list)) != 0 {
		t.Fatal(err, list)
	}
	// Nobody can slip another change in as an approved end.
	forged := end
	forged.Sets = []SetChange{{Zone: "lab.test.", Name: "x.lab.test.", Type: "A", After: &SetState{60, []string{"192.0.2.9"}}}}
	forged.Revision = forged.Seal()
	if _, err = RecordHistory(append(slices.Clone(live), event("record-proposed", "system", forged, until))); err == nil {
		t.Error("accepted a forged end")
	}
	plain := c
	plain.Until = nil
	plain.Revision = plain.Seal()
	if _, err = RecordHistory([]WindowEvent{event("record-proposed", "anna", plain, now), event("record-proposed", "system", plain.End(), until)}); err == nil {
		t.Error("ended a change without an end")
	}
	// A later end replaces the first one.
	r := policyRules()
	r.Records = append(r.Records, Record{Zone: policyZone, Name: "fraud.example." + policyZone, Type: PolicyType, TTL: 60, Values: []string{"allow"}})
	sheet, err := ReadRecordSheet("name,type,ttl,value\nfraud.example,POLICY,60,allow")
	if err != nil {
		t.Fatal(err)
	}
	list, _ = RecordHistory(live)
	if _, _, err = r.Changes(sheet); err != ErrNoChange {
		t.Fatal(err)
	}
	if old, ok := r.Prolonged(sheet, list, now); !ok || old.ID != c.ID {
		t.Fatal(old, ok)
	}
	if _, ok := r.Prolonged(sheet, list, until); ok {
		t.Error("prolonged a change that has ended")
	}
	other, _ := ReadRecordSheet("name,type,ttl,value\nfraud.example,POLICY,60,allow\nads.example,POLICY,60,block")
	if _, ok := r.Prolonged(other, list, now); ok {
		t.Error("prolonged more than the change had")
	}
	later := until.Add(time.Hour)
	longer := c
	longer.ID, longer.Until, longer.Prolongs = "rec-0002", &later, c.ID
	longer.Revision = longer.Seal()
	list, err = RecordHistory(append(slices.Clone(live), event("record-proposed", "anna", longer, now), step("record-approved", longer), step("record-published", longer)))
	if err != nil || len(Temporary(list)) != 1 || Temporary(list)[0].ID != "rec-0002" {
		t.Fatal(err, Temporary(list))
	}
}

func TestExplainName(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	good := func(values ...string) Reply { return Reply{Status: "NOERROR", Values: values, TTL: 20} }
	none := Reply{Status: "NXDOMAIN", TTL: 30, Values: []string{}}
	base := func() Look {
		r := policyRules()
		r.Records = append(r.Records, setting(ForwardType, "lab.test.", "authority 192.0.2.10:5300"), setting(ForwardType, "2.0.192.in-addr.arpa.", "authority 192.0.2.10:5300"))
		return Look{Scope: r.Scope, Rules: r, Access: true, Saved: now.Add(-time.Hour),
			Changes: []RecordChange{{ID: "rec-0001", State: "verified", Requester: "anna", Approver: "ben", Reason: "Phishing", Until: &until, Sets: []SetChange{{Name: "*.ads.example." + policyZone, Type: PolicyType, After: &SetState{60, []string{"block"}}}}}}}
	}
	for name, tc := range map[string]struct {
		ask, typ, from string
		look           func(*Look)
		result         string
		steps          []string
	}{
		"plain":          {"web.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80") }, "Clients of this site get: 192.0.2.80.", []string{"lab.test. has 192.0.2.80, 192.0.2.81 for it.", "The authoritative server says the same.", "asks 192.0.2.10:5300", "No rule of policy.test. covers this name."}},
		"refused client": {"web.lab.test.", "A", "203.0.113.9", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80") }, "The client 203.0.113.9 gets no answer for any name.", []string{"Only these networks may: 127.0.0.0/8, 192.0.2.0/24."}},
		"allowed client": {"web.lab.test.", "A", "192.0.2.46", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80") }, "The client 192.0.2.46 gets: 192.0.2.80.", []string{"because of 192.0.2.0/24"}},
		"exception": {"web.lab.test.", "A", "192.0.2.46", func(l *Look) {
			for i, r := range l.Rules.Records {
				if r.Type == AccessType {
					l.Rules.Records[i].Values = []string{"!192.0.2.46/32", "192.0.2.0/24"}
				}
			}
			l.Resolver = good("192.0.2.80")
		}, "gets no answer for any name", []string{"may not ask the resolver, because of !192.0.2.46/32"}},
		"blocked":              {"cdn.ads.example.", "A", "", func(l *Look) { l.Resolver = none }, "The policy rule for *.ads.example decides, so clients learn that the name does not exist.", []string{"anna asked for it and ben approved it: Phishing. It ends 2026-12-25T09:00:00Z.", "1 more rules look at addresses", "It is not in a zone of this site.", "looks for the responsible servers itself"}},
		"rule not loaded":      {"cdn.ads.example.", "A", "", func(l *Look) { l.Resolver = good("198.51.100.7") }, "Clients of this site get: 198.51.100.7. The policy rule for *.ads.example will change that once the resolver has loaded it.", []string{"The resolver does not follow this rule yet."}},
		"exception not loaded": {"shop.ads.example.", "A", "", func(l *Look) { l.Resolver = none }, "Clients of this site get: no such name.", []string{"can repeat an older answer for about a minute. Or this is the real answer."}},
		"allowed name":         {"shop.ads.example.", "A", "", func(l *Look) { l.Resolver = good("198.51.100.7") }, "get: 198.51.100.7", []string{"The rule for shop.ads.example decides (allow): clients get the real answer."}},
		"negative cache":       {"web.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = none, good("192.0.2.80") }, "get: no such name. The authoritative server already says 192.0.2.80. An older answer in the cache ends by 2026-12-25T08:00:31Z.", []string{"look at forwarding, views and rules about addresses"}},
		"positive cache":       {"absent.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.80"), none }, "get: 192.0.2.80. The authoritative server already says no such name.", []string{"lab.test. has no record for it."}},
		"delegated":            {"www.child.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.77"), Reply{Status: "NOERROR"} }, "get: 192.0.2.77", []string{"child.lab.test. is delegated from lab.test. to ns.child.lab.test."}},
		"alias":                {"www.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80") }, "get: 192.0.2.80", []string{"it is an alias of web.lab.test."}},
		"forwarded by default": {"www.example.", "A", "", func(l *Look) {
			l.Rules.Records = append(l.Rules.Records, setting(ForwardType, ".", "resolver 192.0.2.53:53"))
			l.Resolver = good("198.51.100.7")
		}, "get: 198.51.100.7", []string{"The resolver asks 192.0.2.53:53 for this name, as for every name without another rule."}},
		"forwarded by a change": {"x.corp.example.", "A", "", func(l *Look) {
			l.Rules.Records = append(l.Rules.Records, setting(ForwardType, "corp.example.", "authority 198.51.100.53:53"))
			l.Rules.Own = map[string]bool{"corp.example.": true}
			l.Changes = append(l.Changes, RecordChange{ID: "rec-0002", State: "verified", Requester: "carl", Approver: "ben", Reason: "Merger", Sets: []SetChange{{Name: "corp.example.", Type: ForwardType, After: &SetState{Values: []string{"authority 198.51.100.53:53"}}}}})
			l.Resolver = good("198.51.100.9")
		}, "get: 198.51.100.9", []string{"For names below corp.example. the resolver asks 198.51.100.53:53. carl asked for it and ben approved it: Merger."}},
		"silent interface": {"web.lab.test.", "A", "192.0.2.46", func(l *Look) {
			l.Rules.Unread = map[string]string{AccessType: "PowerDNS Recursor unavailable", ForwardType: "PowerDNS Recursor unavailable"}
			l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80")
		}, "The client 192.0.2.46 gets: 192.0.2.80.", []string{"The resolver does not tell who may ask it. PowerDNS Recursor unavailable.", "does not tell which servers it asks"}},
		"plan agrees": {"web.lab.test.", "A", "", func(l *Look) {
			l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80")
			l.Plan = []Assignment{{Address: "192.0.2.7", Name: "other.lab.test."}, {Address: "192.0.2.80", Name: "web.lab.test."}}
		}, "get: 192.0.2.80", []string{"The address plan that was saved at 2026-12-25T07:00:00Z says the same."}},
		"plan disagrees": {"web.lab.test.", "A", "", func(l *Look) {
			l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80")
			l.Plan = []Assignment{{Address: "192.0.2.79", Name: "web.lab.test."}}
		}, "get: 192.0.2.80", []string{"The address plan that was saved at 2026-12-25T07:00:00Z has 192.0.2.79 for it, so the plan and DNS disagree. Decide with the owner which one is right."}},
		"plan of an address": {"79.2.0.192.in-addr.arpa.", "PTR", "", func(l *Look) {
			l.Resolver, l.Authority = none, none
			l.Plan = []Assignment{{Address: "192.0.2.79", Name: "web.lab.test."}}
		}, "get: no such name", []string{"The address plan that was saved at 2026-12-25T07:00:00Z has web.lab.test. for it, so the plan and DNS disagree."}},
		"plan beside a silent resolver": {"web.lab.test.", "A", "", func(l *Look) {
			l.Resolver, l.Authority = Reply{Problem: "No answer."}, good("192.0.2.80")
			l.Plan = []Assignment{{Address: "192.0.2.80", Name: "web.lab.test."}}
		}, "", []string{"The address plan that was saved at 2026-12-25T07:00:00Z has 192.0.2.80 for it."}},
		"other type": {"web.lab.test.", "MX", "", func(l *Look) {
			l.Resolver, l.Authority = Reply{Status: "NOERROR", TTL: 9}, Reply{Status: "NOERROR", TTL: 9}
		}, "get: no record of this type.", []string{"has this name, but no MX record"}},
		"bogus": {"signed.example.", "A", "", func(l *Look) { l.Resolver = Reply{Problem: "It answered SERVFAIL.", Validation: Bogus} }, "get an error. The signatures of this domain do not fit", []string{"refuses the answer"}},
		"alias elsewhere": {"www.lab.test.", "A", "", func(l *Look) {
			l.Resolver, l.Authority = good("198.51.100.7"), Reply{Status: "NOERROR", Alias: "cdn.example."}
			l.Resolver.Alias = "cdn.example."
		}, "Clients of this site get: 198.51.100.7.", []string{"says the same: an alias of cdn.example., which it does not answer itself"}},
		"alias changed": {"www.lab.test.", "A", "", func(l *Look) {
			l.Resolver, l.Authority = good("198.51.100.7"), Reply{Status: "NOERROR", Alias: "new.example."}
			l.Resolver.Alias = "cdn.example."
		}, "The authoritative server already says an alias of new.example.", nil},
		"nothing anywhere": {"absent.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = Reply{Problem: "No usable answer."}, none }, "get no usable answer from the resolver", nil},
		"silent resolver":  {"web.lab.test.", "A", "", func(l *Look) { l.Resolver, l.Authority = Reply{Problem: "No usable answer."}, good("192.0.2.80") }, "get no answer, although the authoritative server has one", nil},
		"zones unread": {"web.lab.test.", "A", "", func(l *Look) {
			l.RulesError = "PowerDNS unavailable."
			l.Rules.Records = nil
			l.Resolver, l.Authority = good("192.0.2.80"), good("192.0.2.80")
		}, "get: 192.0.2.80", []string{"The zones could not be read. PowerDNS unavailable."}},
	} {
		l := base()
		tc.look(&l)
		out := l.Explain(tc.ask, tc.typ, tc.from, now)
		if !strings.Contains(out.Result, tc.result) {
			t.Errorf("%s: %q, want %q", name, out.Result, tc.result)
		}
		for _, want := range tc.steps {
			if !slices.ContainsFunc(out.Steps, func(s ExplainStep) bool { return strings.Contains(s.Text, want) }) {
				t.Errorf("%s: no step %q in %+v", name, want, out.Steps)
			}
		}
	}
}
