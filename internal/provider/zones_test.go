// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func TestFurtherZoneSettings(t *testing.T) {
	yes := true
	good := func() Config {
		c := newCloud(t, "route53", true).site
		c.Zones = []MoreZone{{Name: "example.com.", ID: "ZPUBLIC", Public: &yes, Servers: []string{"198.51.100.1:53", "198.51.100.2:53"}, Resolver: "none"}, {Name: "_msdcs.lab.test.", ID: "ZMSDCS", Resolver: "192.0.2.53:53"}}
		return c
	}
	c := good()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for zone, want := range map[string][]Server{
		"lab.test.":        {{"authority", "192.0.2.10:5300"}, {"resolver", "192.0.2.10:53"}},
		"example.com.":     {{"authority", "198.51.100.1:53"}, {"authority", "198.51.100.2:53"}},
		"_msdcs.lab.test.": {{"authority", "192.0.2.10:5300"}, {"resolver", "192.0.2.53:53"}},
	} {
		if got := c.Servers(zone); !slices.Equal(got, want) {
			t.Error(zone, got)
		}
	}
	for name, zone := range map[string]string{"www.example.com.": "example.com.", "example.com.": "example.com.", "dc._msdcs.lab.test.": "_msdcs.lab.test.", "web.lab.test.": "lab.test.", "5.2.0.192.in-addr.arpa.": "2.0.192.in-addr.arpa.", "notexample.com.": ""} {
		if got := c.ZoneOf(name); got != zone {
			t.Error(name, got)
		}
	}
	if !c.recurses("192.0.2.53:53") || c.recurses("198.51.100.1:53") || !maps.Equal(c.OpenZones(), map[string]bool{"example.com.": true, "_msdcs.lab.test.": false}) || !c.Holds("example.com.") {
		t.Error("wrong parts", c.OpenZones())
	}
	for name, edit := range map[string]func(*Config){
		"the zone of the site": func(c *Config) { c.Zones[0].Name = "lab.test." },
		"twice":                func(c *Config) { c.Zones[1].Name = "example.com." },
		"no dot at the end":    func(c *Config) { c.Zones[0].Name = "example.com" },
		"capital letters":      func(c *Config) { c.Zones[0].Name = "Example.com." },
		"the root":             func(c *Config) { c.Zones[0].Name = "." },
		"a wildcard":           func(c *Config) { c.Zones[0].Name = "*.example.com." },
		"no ID":                func(c *Config) { c.Zones[0].ID = "" },
		"a path as ID":         func(c *Config) { c.Zones[0].ID = "../x" },
		"the ID of the site":   func(c *Config) { c.Zones[0].ID = "ZFORWARD" },
		"a server by name":     func(c *Config) { c.Zones[0].Servers = []string{"ns1.example.com:53"} },
		"a server twice":       func(c *Config) { c.Zones[0].Servers = []string{"198.51.100.1:53", "198.51.100.1:53"} },
		"resolver by name":     func(c *Config) { c.Zones[1].Resolver = "resolver" },
		"its own resolver":     func(c *Config) { c.Zones[0].Resolver = "198.51.100.1:53" },
		"IDs without a cloud":  func(c *Config) { c.Cloud, c.API, c.KeyFile = nil, "127.0.0.1:8081", "/key" },
		"too many":             func(c *Config) { c.Zones = make([]MoreZone, 51) },
	} {
		c := good()
		edit(&c)
		if c.Validate() == nil {
			t.Error("accepted", name)
		}
	}
}

// Every provider changes a further zone like the two of the site, and one that is
// gone stops nothing else.
func TestCloudChangesFurtherZones(t *testing.T) {
	for _, name := range cloudProviders[:3] {
		x := newCloud(t, name, false)
		id := map[string]string{"route53": "ZMORE", "azure": "more.test", "google": "more-zone"}[name]
		x.srv.Zones[id] = "more.test."
		x.store.Zones["more.test."] = []standin.Set{{Name: "more.test.", Type: "SOA", TTL: 900, Values: []string{"ns1.example. host.example. 1 7200 900 1209600 86400"}}, {Name: "a.more.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.60"}}}
		x.site.Zones = []MoreZone{{Name: "more.test.", ID: id}, {Name: "gone.test.", ID: map[string]string{"route53": "ZGONE", "azure": "gone.test", "google": "gone-zone"}[name]}}
		if err := x.site.Validate(); err != nil {
			t.Fatal(name, err)
		}
		records, problems := x.site.MoreRecords(t.Context())
		if r := find(records, "a.more.test.", "A"); len(records) != 2 || r.Zone != "more.test." || len(problems) != 1 || problems["gone.test."] == "" {
			t.Fatal(name, records, problems)
		}
		w, err := x.site.Writer(x.grant)
		if err != nil {
			t.Fatal(err)
		}
		change := []ddi.SetChange{{Zone: "more.test.", Name: "a.more.test.", Type: "A", Before: was(60, "192.0.2.60"), After: was(60, "192.0.2.61")}, {Zone: "more.test.", Name: "b.more.test.", Type: "A", After: was(60, "192.0.2.62")}}
		if err := w.ChangeSets(t.Context(), change); err != nil {
			t.Fatal(name, err)
		}
		records, _ = x.site.MoreRecords(t.Context())
		if left, err := ddi.Remaining(change, records); err != nil || len(left) != 0 {
			t.Fatal(name, left, err)
		}
		if sets, _ := x.store.List("lab.test."); len(sets) != 6 {
			t.Error(name, "touched the zone of the site", sets)
		}
		for _, bad := range []ddi.SetChange{{Zone: "more.test.", Name: "x.lab.test.", Type: "A", After: was(60, "192.0.2.1")}, {Zone: "other.test.", Name: "x.other.test.", Type: "A", After: was(60, "192.0.2.1")}} {
			if w.ChangeSets(t.Context(), []ddi.SetChange{bad}) == nil {
				t.Error(name, "wrote outside", bad)
			}
		}
		if name == "azure" {
			continue
		}
		// A validation value belongs to the closest zone.
		value := strings.Repeat("v", 43)
		if err := w.ChangeTXT(t.Context(), "_acme-challenge.www.more.test.", value, true); err != nil {
			t.Fatal(name, err)
		}
		if sets, _ := x.store.List("more.test."); !slices.ContainsFunc(sets, func(s standin.Set) bool {
			return s.Name == "_acme-challenge.www.more.test." && s.Values[0] == `"`+value+`"`
		}) {
			t.Error(name, sets)
		}
		if w.ChangeTXT(t.Context(), "_acme-challenge.www.other.test.", value, true) == nil {
			t.Error("published a value in a zone of others")
		}
	}
}

func TestPowerDNSNamesFurtherZonesInItsWay(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.Method+" "+strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/servers/localhost/zones/"))
		if r.Method == http.MethodPatch {
			w.WriteHeader(204)
			return
		}
		zone := strings.NewReplacer("=5F", "_", "=2F", "/").Replace(strings.TrimPrefix(r.URL.Path, "/api/v1/servers/localhost/zones/"))
		if zone == "silent.test." {
			w.WriteHeader(500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": zone, "rrsets": []any{map[string]any{"name": zone, "type": "SOA", "ttl": 60, "records": []any{map[string]any{"content": "a. b. 1 2 3 4 5"}}}}})
	}))
	defer web.Close()
	c := newCloud(t, "route53", false).site
	c.Cloud, c.API, c.KeyFile = nil, strings.TrimPrefix(web.URL, "http://"), keep(t, "key", "synthetic")
	c.Zones = []MoreZone{{Name: "_msdcs.corp.example."}, {Name: "0/25.3.0.192.in-addr.arpa."}, {Name: "silent.test."}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	list, problems := c.MoreRecords(t.Context())
	if len(list) != 2 || problems["silent.test."] != "PowerDNS HTTP 500" {
		t.Fatal(list, problems)
	}
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{{Zone: "_msdcs.corp.example.", Name: "_ldap._tcp.dc._msdcs.corp.example.", Type: "SRV", After: was(60, "0 100 389 dc1.corp.example.")}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GET =5Fmsdcs.corp.example.", "GET 0=2F25.3.0.192.in-addr.arpa.", "PATCH =5Fmsdcs.corp.example."} {
		if !slices.Contains(paths, want) {
			t.Errorf("no %q in %q", want, paths)
		}
	}
}

// Whoever moves a signed zone must know it, and also that nobody could tell.
func TestSignedZonesAreNamed(t *testing.T) {
	key, err := dns.NewRR("lab.test. 60 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")
	if err != nil {
		t.Fatal(err)
	}
	answer := func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		switch q.Question[0].Name {
		case "lab.test.":
			m.Answer = []dns.RR{key}
		case "2.0.192.in-addr.arpa.":
			m.Rcode = dns.RcodeRefused
		}
		w.WriteMsg(m)
	}
	// The further zone has servers of its own, so nobody may ask the others for it.
	servers(t, map[string]dns.HandlerFunc{"192.0.2.10:5300": answer, "198.51.100.1:53": answer})
	c := newCloud(t, "route53", false).site
	c.Zones = []MoreZone{{Name: "more.test.", ID: "ZMORE", Servers: []string{"198.51.100.1:53"}}, {Name: "gone.test.", ID: "ZGONE", Servers: []string{"198.51.100.9:53"}}}
	signed, unknown := c.Signed(t.Context(), []string{"lab.test.", "2.0.192.in-addr.arpa.", "more.test.", "gone.test."})
	if !slices.Equal(signed, []string{"lab.test."}) || !slices.Equal(unknown, []string{"2.0.192.in-addr.arpa.", "gone.test."}) {
		t.Error(signed, unknown)
	}
}

// A move takes further zones along if the new provider names them.
func TestMoveWithAFurtherZone(t *testing.T) {
	from, to := newCloud(t, "route53", false), newCloud(t, "google", false)
	soa := standin.Set{Name: "more.test.", Type: "SOA", TTL: 900, Values: []string{"ns1.example. host.example. 1 7200 900 1209600 86400"}}
	from.srv.Zones["ZMORE"], to.srv.Zones["more-zone"] = "more.test.", "more.test."
	from.store.Zones["more.test."] = []standin.Set{soa, {Name: "a.more.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.60"}}}
	to.store.Zones["more.test."] = []standin.Set{soa}
	from.site.Zones = []MoreZone{{Name: "more.test.", ID: "ZMORE"}, {Name: "stays.test.", ID: "ZSTAYS"}}
	m := Move{Cloud: to.site.Cloud, Authority: "192.0.2.20:53", UpdateKeyFile: to.grant.UpdateKeyFile, Lock: "/run/lock", Zones: []MoreZone{{Name: "more.test.", ID: "more-zone"}}}
	next, err := m.Writer(from.site)
	if err != nil {
		t.Fatal(err)
	}
	a, err := from.site.ReadZones(t.Context(), next.MoreNames()...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := next.ReadZones(t.Context(), next.MoreNames()...)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ddi.CompareZones(a, b, next.Writes), func(r ddi.MoveRow) bool { return r.Name == "a.more.test." && r.State == "missing" })
	if i < 0 {
		t.Fatal("the further zone is no part of the move")
	}
	if err := next.CreateSets(t.Context(), []ddi.MoveSet{{Zone: "more.test.", Name: "a.more.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.60"}}}); err != nil {
		t.Fatal(err)
	}
	if sets, _ := to.store.List("more.test."); len(sets) != 2 {
		t.Fatal(sets)
	}
	m.Zones = []MoreZone{{Name: "unknown.test.", ID: "x"}}
	if _, err := m.Target(from.site); err == nil || !strings.Contains(err.Error(), "which this site does not have") {
		t.Error(err)
	}
	if err := next.CreateSets(t.Context(), []ddi.MoveSet{{Zone: "stays.test.", Name: "a.stays.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.60"}}}); err == nil || errors.Is(err, ErrPrerequisite) {
		t.Error("wrote a zone that does not move", err)
	}
}
