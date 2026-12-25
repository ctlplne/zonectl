// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
	"zonectl/internal/store"
)

// One device gets an IPv4 and an IPv6 address from two sites that share the
// forward zone. Neither site may disturb the other's record.
func TestDualStackDevice(t *testing.T) {
	b := newBench(t)
	b.zones.Apply(reverse6, nil, []standin.Set{{Name: reverse6, Type: "SOA", TTL: 900, Values: []string{"ns1.example. host.example. 1 7200 900 1209600 86400"}}})
	b.cloud.Set(func(s *standin.Server) { s.Zones["ZREVERSE6"] = reverse6 })
	six := &bench{t: t, tokens: b.tokens, zones: b.zones, cloud: b.cloud, leases: []any{}}
	json.Unmarshal([]byte(`{"Dhcp6":{"dhcp-ddns":{"enable-updates":false},"subnet6":[{"id":17,"subnet":"2001:db8:7::/64","valid-lifetime":28800,"pools":[{"pool":"2001:db8:7::100/120"}],
	 "option-data":[{"name":"dns-servers","data":"2001:db8:7::10"},{"name":"domain-search","data":"lab.test"}],"reservations":[]}]}}`), &six.kea)
	path := b.Provider.Socket + "6"
	six.serveKea(path)
	srv := *b.Server
	srv.Provider.Scope.Prefix, srv.Provider.Scope.Reverse, srv.Provider.Scope.SubnetID = "2001:db8:7::/64", reverse6, 17
	srv.Provider.Socket, srv.Provider.Resolver, srv.Provider.Authority = path, "[2001:db8:7::10]:53", "[2001:db8:7::10]:5300"
	cloud := *b.Provider.Cloud
	cloud.Reverse = "ZREVERSE6"
	srv.Provider.Cloud = &cloud
	srv.Delegated = ddi.Range{First: "2001:db8:7::50", Last: "2001:db8:7::5f"}
	grant := b.Execution
	grant.Scope, grant.Socket, grant.Lock = srv.Provider.Scope, path, filepath.Join(t.TempDir(), "lock6")
	srv.Execution = grant
	srv.DB = store.DB{Scope: srv.Provider.Scope, Pool: b.DB.Pool}
	six.Server = &srv
	if err := srv.Provider.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := srv.Provider.Manage(grant); err != nil {
		t.Fatal(err)
	}
	if _, err := newEstate([]*Server{b.Server, six.Server}); err != nil {
		t.Fatal(err)
	}
	const duid = "00:03:00:01:02:00:00:00:00:07"
	six.do("netops", "refresh", "address,name,device,owner\n2001:db8:7::45,plotter.lab.test,00:03:00:01:02:00:00:00:00:45,Facilities\n", 200, nil)
	six.do("developer", "request", obj{"ID": "printer-07-v6", "Request": obj{"Name": "printer-07.lab.test", "Device": "02:00:00:00:00:zz", "Owner": "F", "Reason": "t", "RetireOn": "2099-01-01"}}, 409, nil)

	// Both are requested before either is published, and applied in turn.
	four := b.approved("printer-07-v4", "07")
	var w store.Work
	six.do("developer", "request", obj{"ID": "printer-07-v6", "Request": obj{"Name": "printer-07.lab.test", "Device": strings.ToUpper(strings.ReplaceAll(duid, ":", "")), "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}, 200, &w)
	if w.Plan.Claim.Address != "2001:db8:7::50" || w.Plan.Claim.Device != duid {
		t.Fatal(w.Plan.Claim)
	}
	six.do("reviewer", "approve", obj{"ID": "printer-07-v6", "Revision": w.Revision}, 200, &w)
	b.do("netops", "apply", obj{"ID": "printer-07-v4", "Revision": four.Revision}, 200, nil)
	six.do("netops", "apply", obj{"ID": "printer-07-v6", "Revision": w.Revision}, 200, &w)
	types := func() string {
		var out []string
		sets, _ := b.zones.List("lab.test.")
		for _, typ := range []string{"A", "AAAA"} {
			for _, s := range sets {
				if s.Name == "printer-07.lab.test." && s.Type == typ {
					out = append(out, strings.Join(s.Values, ","))
				}
			}
		}
		return strings.Join(out, " ")
	}
	if types() != "192.0.2.50 2001:db8:7::50" || w.State != "awaiting-observation" {
		t.Fatal(types(), w.State)
	}
	for _, x := range []struct {
		b  *bench
		id string
	}{{b, "printer-07-v4"}, {six, "printer-07-v6"}} {
		var c ddi.DeviceCheck
		if x.b.do("netops", "device?id="+x.id, nil, 200, &c); !c.Complete || !c.Expected || len(c.Drift) != 0 {
			t.Fatalf("%s %+v", x.id, c)
		}
	}

	now := time.Now().Unix()
	six.mu.Lock()
	six.leases = []any{obj{"ip-address": "2001:db8:7::50", "duid": duid, "type": "IA_NA", "cltt": now - 5, "valid-lft": 28800, "state": 0, "subnet-id": 17, "iaid": 1},
		obj{"ip-address": "2001:db8:7100::", "duid": duid, "type": "IA_PD", "prefix-len": 64, "cltt": now - 5, "valid-lft": 28800, "state": 0, "subnet-id": 17, "iaid": 1}}
	six.mu.Unlock()
	report := obj{"ID": "printer-07-v6", "Revision": w.Revision, "Device": duid, "Address": "2001:db8:7::50", "DNS": "2001:db8:7::10", "Domain": "lab.test", "Forward": "2001:db8:7::50", "Reverse": "printer-07.lab.test.",
		"Location": "bench/internal", "Bound": now - 60, "Renewed": now - 5, "Queried": now, "Lifetime": 28800}
	six.do("client", "observe", report, 200, &w)
	if w.State != "verified" {
		t.Fatal(w.State)
	}

	// Retiring IPv6 leaves IPv4 alone.
	six.do("developer", "retire", obj{"ID": "printer-07-v6", "Revision": w.Revision, "Reason": "replaced"}, 200, &w)
	six.do("reviewer", "review", obj{"ID": "printer-07-v6", "Revision": w.Revision}, 200, &w)
	six.do("netops", "withdraw", obj{"ID": "printer-07-v6", "Revision": w.Revision}, 200, &w)
	if types() != "192.0.2.50" || w.State != "on-hold" {
		t.Fatal(types(), w.State)
	}
	var c ddi.DeviceCheck
	if b.do("netops", "device?id=printer-07-v4", nil, 200, &c); !c.Complete || len(c.Drift) != 0 {
		t.Fatal(c)
	}
	var found inventoryResults
	if six.do("netops", "search?q=2001:db8:7::/64", nil, 200, &found); found.Matches == 0 {
		t.Fatal(found)
	}
	var out Bundle
	if six.do("netops", "export", nil, 200, &out); !strings.Contains(strings.Join(out.Exceptions, " "), "This is an IPv6 site") {
		t.Fatal(out.Exceptions)
	}
	var capacity struct{ Blocked, Total string }
	six.do("netops", "capacity", obj{"Block": "site", "Bits": 128, "Used": "", "Excluded": "", "Target": "", "TargetUsed": ""}, 200, &capacity)
}
