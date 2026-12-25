// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
)

// widen gives the site a further zone, which exists at the provider and answers.
func (b *bench) widen() {
	b.zones.Zones["example.com."] = []standin.Set{{Name: "example.com.", Type: "SOA", TTL: 900, Values: []string{"ns1.example. host.example. 1 7200 900 1209600 86400"}}, {Name: "example.com.", Type: "NS", TTL: 900, Values: []string{"ns1.example."}},
		{Name: "www.example.com.", Type: "A", TTL: 60, Values: []string{"198.51.100.10"}}}
	b.cloud.Set(func(s *standin.Server) { s.Zones["ZMORE"] = "example.com." })
	b.more = "example.com."
	b.Provider.Zones = []provider.MoreZone{{Name: "example.com.", ID: "ZMORE"}}
	if err := b.Provider.Validate(); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) at(zone, name, typ string) string {
	sets, _ := b.zones.List(zone)
	for _, s := range sets {
		if s.Name == name && s.Type == typ {
			return strings.Join(s.Values, " ")
		}
	}
	return ""
}

func TestFurtherZoneLifecycle(t *testing.T) {
	b := newBench(t)
	b.widen()
	var who struct{ Zones []string }
	b.do("developer", "identity", nil, 200, &who)
	if r := b.zone("client", "?q=www"); !slices.Equal(who.Zones, []string{"example.com."}) || !slices.Contains(r.Zones, "example.com.") || r.Matches != 1 || r.Sets[0].Zone != "example.com." || r.Sets[0].Keeper != "" {
		t.Fatalf("%+v %+v", who, r)
	}
	// One change can touch several zones, and each one shows its own state.
	c := b.askRecords("developer", "rec-more-01", "action,name,type,ttl,value\nset,www.example.com,A,60,198.51.100.20\nset,intranet,CNAME,300,www.example.com\nset,www.corp.example,TXT,60,x")
	if c.Sets[0].Zone != "example.com." || c.Sets[0].Before.Values[0] != "198.51.100.10" || !slices.ContainsFunc(c.Views, func(v string) bool { return strings.Contains(v, "it became www.corp.example.lab.test. Write a dot") }) {
		t.Fatalf("%+v", c)
	}
	b.records("reviewer", step("approve", c))
	if c = b.records("netops", step("apply", c)); c.State != "verified" || len(c.Answers) != 6 {
		t.Fatalf("%+v", c)
	}
	if b.at("example.com.", "www.example.com.", "A") != "198.51.100.20" || b.at("lab.test.", "intranet.lab.test.", "CNAME") != "www.example.com." {
		t.Fatal(b.zones.Zones)
	}
	var out ddi.Explained
	b.do("client", "explain?name=www.example.com", nil, 200, &out)
	if out.Result != "Clients of this site get: 198.51.100.20." || !slices.ContainsFunc(out.Steps, func(s ddi.ExplainStep) bool { return s.Text == "example.com. has 198.51.100.20 for it." }) {
		t.Fatalf("%+v", out)
	}
	// A validation value for a public name goes into the closest zone.
	b.Challenges = []ddi.ChallengeGrant{{User: "trstctl", Names: []string{"www.example.com."}, Until: time.Now().Add(time.Hour)}}
	if err := b.Challenges[0].Validate(b.Provider.Scope); err == nil {
		t.Error("a grant for a zone that the site does not have")
	}
	if err := b.Challenges[0].Validate(b.Provider.Scope, b.Provider.MoreNames()...); err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("A", 43)
	b.do("trstctl", "challenge", obj{"ID": "acme-0001", "Host": "www.example.com", "Value": value}, 200, nil)
	if b.at("example.com.", "_acme-challenge.www.example.com.", "TXT") != `"`+value+`"` {
		t.Fatal(b.zones.Zones["example.com."])
	}
	contains(t, b.do("developer", "records", preview("name,type,value\n_acme-challenge.www.example.com,TXT,x"), 409, nil), "belongs to a certificate validation")
	b.do("trstctl", "unchallenge", obj{"ID": "acme-0001"}, 200, nil)
	// Whoever leaves takes the further zone along.
	bundle := b.do("netops", "export", nil, 200, nil)
	if !strings.Contains(bundle, `"Zones":[{`) || !strings.Contains(bundle, `"Zone":"example.com."`) {
		t.Fatal("the export lacks the further zone")
	}
	// A zone that leaves the configuration looks as if its records were gone.
	gone := b.askRecords("developer", "rec-more-04", "action,name,type\ndelete,www.example.com,A")
	b.records("reviewer", step("approve", gone))
	zones := b.Provider.Zones
	b.Provider.Zones = nil
	contains(t, b.do("netops", "records", step("apply", gone), 409, nil), "The site configuration does not name the zone example.com. any more. Add it again before you go on with this change.")
	if x := b.recordList("netops").Requests[0]; x.State != "approved" || b.at("example.com.", "www.example.com.", "A") == "" {
		t.Fatalf("a removal counts as done without any write: %+v", x)
	}
	b.records("reviewer", step("cancel", gone))
	b.Provider.Zones = zones
	// While the further zone is away, the zone of the site goes on.
	b.cloud.Set(func(s *standin.Server) { delete(s.Zones, "ZMORE") })
	if r := b.zone("client", ""); len(r.Problems) != 1 || !strings.HasPrefix(r.Problems[0], "The zone example.com. could not be read.") {
		t.Fatalf("%+v", r.Problems)
	}
	contains(t, b.do("developer", "records", preview("name,type,value\nshop.example.com,A,198.51.100.21"), 409, nil), "he zone example.com. cannot be read now")
	if x := b.records("developer", preview("action,name,type\ndelete,intranet,CNAME")); !slices.Contains(x.Views, "Records that lead to these names could stand in example.com., which cannot be read now.") {
		t.Fatalf("nobody is told that a zone could not be searched: %q", x.Views)
	}
	d := b.askRecords("developer", "rec-more-02", "name,type,value\nshop,A,192.0.2.80")
	b.records("reviewer", step("approve", d))
	if d = b.records("netops", step("apply", d)); d.State != "verified" {
		t.Fatalf("%+v", d)
	}
	contains(t, b.do("netops", "export", nil, 200, nil), "The zone example.com. could not be read and is missing here.")
	contains(t, b.do("developer", "records", obj{"Action": "undo", "ID": "rec-more-03", "Of": "rec-more-01", "Rows": "", "Revision": "", "Reason": "x", "Until": ""}, 409, nil), "he zone example.com. cannot be read now")
}

// Two sites can share a zone. Neither may touch a device of the other.
func TestRecordsLeaveDevicesOfOtherSitesAlone(t *testing.T) {
	b, annex := planned(t)
	annex.Users, annex.Delegated = b.Users, ddi.Range{First: "198.18.96.50", Last: "198.18.96.59"}
	there := b.on(annex)
	there.do("netops", "refresh", "address,name,device,owner\n198.18.96.60,door.lab.test,02:00:00:00:00:60,Facilities\n", 200, nil)
	there.do("developer", "request", obj{"ID": "camera-01-001", "Request": obj{"Name": "camera-01.lab.test", "Device": "02:00:00:00:00:61", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}, 200, nil)
	contains(t, b.do("developer", "records", preview("name,type,value\ncamera-01,TXT,x"), 409, nil), "camera-01.lab.test. belongs to a device of the site annex. Change it there instead")
	// Its own site names the change, and the other direction works as well.
	contains(t, there.do("developer", "records", preview("name,type,value\ncamera-01,TXT,x"), 409, nil), "belongs to the device change camera-01-001")
	b.approved("printer-07-001", "07")
	contains(t, there.do("developer", "records", preview("name,type,value\nprinter-07,TXT,x"), 409, nil), "belongs to a device of the site bench")
	// Two sites cannot both look after a further zone.
	b.widen()
	if _, err := newEstate([]*Server{b.Server, annex}); err != nil {
		t.Fatal(err)
	}
	annex.Provider.Zones = b.Provider.Zones
	if _, err := newEstate([]*Server{b.Server, annex}); err == nil || !strings.Contains(err.Error(), "both name the zone example.com. Leave it out of Zones at one of them") {
		t.Error(err)
	}
	// Another routing domain has other addresses, but the same names.
	annex.Provider.Scope.Domain = "guests"
	if _, err := newEstate([]*Server{b.Server, annex}); err == nil {
		t.Error("two sites look after one zone, because their routing domains differ")
	}
	annex.Provider.Scope.Domain = b.Provider.Scope.Domain
	annex.Provider.Zones = []provider.MoreZone{{Name: b.Provider.Scope.Reverse, ID: "ZREVERSE"}}
	if _, err := newEstate([]*Server{b.Server, annex}); err == nil || !strings.Contains(err.Error(), "both name the zone") {
		t.Error(err)
	}
}
