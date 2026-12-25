// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

func TestSearchRelationships(t *testing.T) {
	now := time.Unix(100, 0)
	scope := ddi.Scope{Tenant: "red", Prefix: "192.0.2.0/24", Site: "test", View: "inside", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}
	a := ddi.Assignment{Name: "plotter.lab.test.", Address: "192.0.2.45", Device: "02:00:00:00:00:45", Owner: "Facilities", Tags: "lobby printers"}
	snap := ddi.Snapshot{Scope: scope, Plan: []ddi.Assignment{a}, Network: ddi.DHCP{Prefix: scope.Prefix, Leases: []ddi.Lease{{Device: a.Device, Address: "192.0.2.46", End: 110}}},
		Records: []ddi.Record{{Type: "PTR", Name: "45.2.0.192.in-addr.arpa.", Values: []string{"wrong.lab.test."}, ManagedType: true}, {Type: "A", Name: "unused.lab.test.", Values: []string{"192.0.2.46"}, ManagedType: true}, {Type: "A", Name: "other.lab.test.", Disabled: []string{"192.0.2.50"}, ManagedType: true}}}
	for _, sys := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		snap.Sources = append(snap.Sources, ddi.Source{System: sys, Location: "test/inside", Observed: now, Expires: now.Add(time.Minute)})
	}
	job := store.Work{State: "verified", Plan: ddi.Plan{Scope: scope, ID: "printer-07", Claim: a}}
	foreign := job
	foreign.Plan.Scope.Tenant = "blue"
	foreign.Plan.ID = "not-visible"
	query := func(term string) inventoryResults {
		return inventorySearch(snap, []store.Work{job, foreign}, term, now)
	}
	for _, q := range []string{"FACILITIES", "plotter.lab.test", "192.0.2.45", "192.0.2.44/31", "#lobby", "printer-07"} {
		result := query(q)
		have := map[string]bool{}
		for _, e := range result.Entries {
			have[e.Kind] = true
			if e.ChangeID == "not-visible" || e.Name == "unused.lab.test." {
				t.Fatalf("unexpected transitive link or scope leak for %q: %+v", q, e)
			}
		}
		if !result.Current || result.Matches < 1 || !have["Address plan"] || !have["Kea lease"] || !have["PowerDNS"] || !have["Device change"] || !have["Finding"] {
			t.Fatalf("missing facts for %q: %+v", q, result)
		}
	}
	// A MAC query directly matches both the intended and leased addresses.
	// An owner query matches only the former, so the latter's A is two hops away.
	if plain, dashed := query("020000000045"), query("02-00-00-00-00-45"); plain.Matches == 0 || plain.Matches != dashed.Matches {
		t.Fatal("a MAC address without separators is not found", plain.Matches, dashed.Matches)
	}
	result := query("02-00-00-00-00-45")
	var directLease, relatedA bool
	for _, e := range result.Entries {
		if e.Kind == "Kea lease" && e.Matched {
			directLease = true
		}
		if e.Name == "unused.lab.test." && !e.Matched {
			relatedA = true
		}
		if e.ChangeID == "not-visible" {
			t.Fatal("foreign scope")
		}
	}
	if !directLease || !relatedA {
		t.Fatal(result)
	}
	for _, q := range []string{"#lobb", "not-visible", "192.0.2.5", "192.0.2.128/25"} {
		if out := query(q); out.Matches != 0 || len(out.Entries) != 0 {
			t.Fatal(q, out)
		}
	}
	if out := query("192.0.2.50"); len(out.Entries) != 1 || !strings.Contains(out.Entries[0].Detail, "disabled") {
		t.Fatal(out)
	}
	snap.Sources[0].Expires = now
	if out := query("#lobby"); out.Current || out.Matches != 2 {
		t.Fatal("stale coverage or incorrect direct matches", out)
	}
}

func TestSearchRejectsAmbiguity(t *testing.T) {
	token := strings.Repeat("a", 64)
	s := Server{Users: []User{{"op", "operator", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}}}
	for _, q := range []string{"", "q=", "q=first&q=last", "q=one&tenant=two", "q=a%00b", "q=%ff", "q=" + strings.Repeat("a", 257)} {
		req := httptest.NewRequest("GET", "http://"+endpoint+"/v1/search?"+q, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 400 {
			t.Fatal(w.Code, q)
		}
	}
}
