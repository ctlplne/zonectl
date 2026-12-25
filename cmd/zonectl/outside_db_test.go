// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

func TestSightingsInformAndDecideNothing(t *testing.T) {
	b := newBench(t)
	b.tokens["lisbon"] = "synthetic-token-for-lisbon" + strings.Repeat("0", 24)
	b.Users = append(b.Users, User{"lisbon", probeRole, digest(b.tokens["lisbon"])})
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	report := func(edit func(obj)) obj {
		r := obj{"Location": "Lisbon office", "Server": "198.51.100.7:53", "Name": "Printer-07.lab.test", "Type": "A", "Status": "NOERROR", "Values": "192.0.2.50", "Observed": stamp(0)}
		if edit != nil {
			edit(r)
		}
		return r
	}
	var check ddi.DeviceCheck
	b.do("netops", "device?id=printer-07-001", nil, 200, &check)
	if !check.Complete || len(check.Drift) != 0 || check.Elsewhere == nil || len(check.Elsewhere) != 0 {
		t.Fatalf("%+v", check)
	}
	b.do("client", "sighting", report(nil), 403, nil)
	for _, path := range []string{"inventory", "changes", "history", "device?id=printer-07-001"} {
		b.do("lisbon", path, nil, 403, nil)
	}
	for name, edit := range map[string]func(obj){"old": func(r obj) { r["Observed"] = "2020-01-01T00:00:00Z" }, "zone": func(r obj) { r["Name"] = "www.example.com" }, "server": func(r obj) { r["Server"] = "ns.example" },
		"value": func(r obj) { r["Values"] = "text" }, "status": func(r obj) { r["Status"] = "FINE" }, "extra": func(r obj) { r["Verified"] = "yes" }, "place": func(r obj) { r["Location"] = "<b>" }} {
		if out := b.do("lisbon", "sighting", report(edit), 400, nil); out == "" {
			t.Fatal(name)
		}
	}
	if out := b.do("lisbon", "sighting", report(nil), 200, nil); !strings.Contains(out, "true") {
		t.Fatal(out)
	}
	if out := b.do("lisbon", "sighting", report(nil), 200, nil); !strings.Contains(out, "false") {
		t.Fatal("stored the same report twice", out)
	}
	b.do("lisbon", "sighting", report(func(r obj) { r["Values"] = "192.0.2.99" }), 200, nil)
	b.do("lisbon", "sighting", report(func(r obj) { r["Location"], r["Status"], r["Values"] = "Porto", "SERVFAIL", "" }), 200, nil)
	b.do("netops", "device?id=printer-07-001", nil, 200, &check)
	if !check.Complete || len(check.Drift) != 0 || len(check.Elsewhere) != 2 || check.Elsewhere[0].Agrees || check.Elsewhere[0].Values[0] != "192.0.2.99" || !check.Elsewhere[0].Recent || check.Elsewhere[1].Status != "SERVFAIL" {
		t.Fatalf("%+v", check)
	}
	// A report from elsewhere never verifies a device or replaces a source.
	if b.state("printer-07-001") != "awaiting-observation" {
		t.Fatal("a probe changed the state")
	}
	b.dnsDown.Store(true)
	b.do("lisbon", "sighting", report(nil), 200, nil)
	b.do("netops", "device?id=printer-07-001", nil, 200, &check)
	if check.Complete {
		t.Fatal("a probe stood in for a missing source")
	}
}
