// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var domainNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func goodDomain() (Registration, DomainCheck) {
	until := domainNow.Add(10 * 24 * time.Hour)
	ns := []string{"ns.edge.test.", "ns.other.test."}
	d := Registration{Name: "edge.test.", Registrar: "Registrar A", Owner: "Web team", Expires: "2027-12-01", Renewal: "manual", Nameservers: ns}
	p := func(server string) ParentView {
		return ParentView{Server: server, Delegated: true, Nameservers: ns, Glue: map[string][]string{"ns.edge.test.": {"192.0.2.21"}}, DS: []string{"1 13 2 AA"}}
	}
	s := func(server string) ServerView {
		return ServerView{Server: server, Serial: 7, Nameservers: ns, Addresses: map[string][]string{"ns.edge.test.": {"192.0.2.21"}}, Keys: 1, Matched: []string{"1 13 2 AA"}, Linked: []string{"1 13 2 AA"}, SignedUntil: &until}
	}
	return d, DomainCheck{Name: d.Name, Parents: []ParentView{p("p1"), p("p2")}, Servers: []ServerView{s("s1"), s("s2")}}
}

func TestDomainProblems(t *testing.T) {
	d, c := goodDomain()
	if list := ProblemsWith(&d, &c, domainNow); len(list) != 0 || !c.Complete() {
		t.Fatal(list)
	}
	soon := domainNow.Add(time.Hour)
	for want, edit := range map[string]func(*Registration, *DomainCheck){
		"warning It expires on 2027-02-22, in 60 days": func(d *Registration, _ *DomainCheck) { d.Expires = "2027-02-22" },
		"urgent It expires on 2027-01-07, in 14 days":  func(d *Registration, _ *DomainCheck) { d.Expires = "2027-01-07" },
		"urgent It expired on 2026-12-23":              func(d *Registration, _ *DomainCheck) { d.Expires = "2026-12-23" },
		"warning It expires on 2027-01-07":             func(d *Registration, _ *DomainCheck) { d.Expires, d.Renewal = "2027-01-07", "automatic" },
		"notice It ended on 2026-12-01 as planned":     func(d *Registration, _ *DomainCheck) { d.Expires, d.Renewal = "2026-12-01", "ending" },
		"warning Parent server p2 could not be read":   func(_ *Registration, c *DomainCheck) { c.Parents[1] = ParentView{Server: "p2", Problem: "No answer."} },
		"warning Parent servers p1 and p2 give":        func(_ *Registration, c *DomainCheck) { c.Parents[1].DS = nil },
		"urgent The parent does not delegate":          func(_ *Registration, c *DomainCheck) { c.Parents = []ParentView{{Server: "p1"}} },
		"urgent Nameserver s2 does not serve":          func(_ *Registration, c *DomainCheck) { c.Servers[1] = ServerView{Server: "s2", Problem: "No answer."} },
		"warning Nameservers serve different versions": func(_ *Registration, c *DomainCheck) { c.Servers[1].Serial = 6 },
		"warning Nameservers s1 and s2 publish":        func(_ *Registration, c *DomainCheck) { c.Servers[1].Nameservers = c.Servers[1].Nameservers[:1] },
		"differs from the register: missing ns.lost.":  func(d *Registration, _ *DomainCheck) { d.Nameservers = append([]string{"ns.lost."}, d.Nameservers...) },
		"differs from the NS records in the zone: unexp": func(_ *Registration, c *DomainCheck) {
			c.Servers = c.Servers[:1]
			c.Servers[0].Nameservers = []string{"ns.edge.test."}
		},
		"urgent The parent has no address for ns.edge": func(_ *Registration, c *DomainCheck) { c.Parents = c.Parents[:1]; c.Parents[0].Glue = nil },
		"urgent The parent sends resolvers for ns.edge": func(_ *Registration, c *DomainCheck) {
			c.Servers[0].Addresses = map[string][]string{"ns.edge.test.": {"192.0.2.99"}}
		},
		"notice The parent knows only 192.0.2.21": func(_ *Registration, c *DomainCheck) {
			c.Servers[0].Addresses = map[string][]string{"ns.edge.test.": {"192.0.2.21", "2001:db8::21"}}
		},
		"urgent No published key matches":              func(_ *Registration, c *DomainCheck) { c.Servers[0].Matched, c.Servers[0].Linked = nil, nil },
		"urgent The key signature of the zone":         func(_ *Registration, c *DomainCheck) { c.Servers[0].Linked = nil },
		"warning The key signature ends at":            func(_ *Registration, c *DomainCheck) { c.Servers[0].SignedUntil = &soon },
		"notice The zone is signed, but":               func(_ *Registration, c *DomainCheck) { c.Parents = c.Parents[:1]; c.Parents[0].DS = nil },
		"warning The register says it expires on 2027": func(_ *Registration, c *DomainCheck) { c.Registry = &RegistryView{Expires: "2028-01-01"} },
		"urgent The registry reports redemption period": func(_ *Registration, c *DomainCheck) {
			c.Registry = &RegistryView{Expires: "2027-12-01", Status: []string{"redemption period"}}
		},
	} {
		d, c := goodDomain()
		edit(&d, &c)
		list := ProblemsWith(&d, &c, domainNow)
		if len(list) != 1 || !strings.Contains(list[0].Level+" "+list[0].Problem, want) || list[0].Owner != "Web team" || list[0].Action == "" {
			t.Errorf("%s: %+v", want, list)
		}
	}
	// The registry decides over the register when both are known.
	d, c = goodDomain()
	c.Registry = &RegistryView{Expires: "2026-12-30"}
	if list := ProblemsWith(&d, &c, domainNow); len(list) != 2 || !strings.Contains(list[1].Problem, "according to the registry") {
		t.Fatal(list)
	}
	if list := ProblemsWith(nil, &c, domainNow); len(list) == 0 || list[0].Owner != "Nobody recorded" {
		t.Fatal(list)
	}
}

func TestDomainAlertsOpenEscalateAndEnd(t *testing.T) {
	d, c := goodDomain()
	register, checks := []Registration{d}, []DomainCheck{c}
	var events []WindowEvent
	at := domainNow
	step := func(want ...string) []DomainAlert {
		t.Helper()
		at = at.Add(time.Hour)
		stored, err := DomainAlerts(events)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range AlertChanges(stored, register, checks, at) {
			raw, _ := json.Marshal(a)
			events = append(events, WindowEvent{Kind: "domain-alert", Occurred: at, Body: raw})
			got = append(got, a.State+" "+a.Level)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("got %v, want %v", got, want)
		}
		stored, _ = DomainAlerts(events)
		return stored
	}
	step()
	checks[0].Servers[0].Matched, checks[0].Servers[0].Linked = nil, nil
	first := step("open urgent")[0].Since
	step() // no repeat
	// The problem disappears together with the evidence. That is not a repair.
	broken := checks[0].Servers
	checks[0].Servers = []ServerView{{Server: "s1", Problem: "No answer."}, {Server: "s2", Problem: "No answer."}}
	step("open urgent", "open urgent")
	checks[0].Servers = broken
	step("fixed urgent", "fixed urgent")
	_, good := goodDomain()
	checks[0] = good
	list := step("fixed urgent")
	for _, a := range list {
		if a.State != "fixed" || a.Fixed == nil {
			t.Fatal(a)
		}
	}
	if i := len(list); i != 3 || !func() bool {
		for _, a := range list {
			if a.Since.Equal(first) {
				return true
			}
		}
		return false
	}() {
		t.Fatal("lost when the problem began", list)
	}
	// The same expiry becomes more serious once, under the same number.
	register[0].Expires = "2027-02-01"
	id := step("open warning")[0].ID
	register[0].Expires = "2027-01-02"
	if a := step("open urgent")[0]; a.ID != id || a.Level != "urgent" {
		t.Fatal(a)
	}
	step()
	// Removing the domain ends its alerts.
	register, checks = nil, nil
	step("fixed urgent")
	if _, err := DomainAlerts([]WindowEvent{{Body: json.RawMessage(`{"ID":"x","State":"other"}`)}}); err == nil {
		t.Fatal("accepted an unknown state")
	}
}

func TestDomainRegister(t *testing.T) {
	head := "domain,registrar,owner,expires,renewal,nameservers\n"
	list, err := Registrations(strings.NewReader(head + "Example.COM,Registrar A,Web team,2027-01-31,manual,ns2.example.net NS1.example.net\n"))
	if err != nil || len(list) != 1 || list[0].Name != "example.com." || strings.Join(list[0].Nameservers, " ") != "ns1.example.net. ns2.example.net." {
		t.Fatal(list, err)
	}
	for _, bad := range []string{
		"", "domain,owner\n", head + "com,R,O,2027-01-31,manual,ns1.x.\n", head + "a.test,R,,2027-01-31,manual,ns1.x\n",
		head + "a.test,R,O,31/01/2027,manual,ns1.x\n", head + "a.test,R,O,2027-01-31,maybe,ns1.x\n", head + "a.test,R,O,2027-01-31,manual,\n",
		head + "a.test,R,O,2027-01-31,manual,ns1.x\nA.TEST.,R,O,2027-01-31,manual,ns1.x\n", head + "a.test,R\n",
	} {
		if _, err := Registrations(strings.NewReader(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
	if list, err := Registrations(strings.NewReader(head)); err != nil || list == nil || len(list) != 0 {
		t.Fatal("an empty register must be possible", list, err)
	}
}
