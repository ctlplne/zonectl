// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

// Two tenants share a site name, prefix and zone. A cached or batched read must
// never show one tenant the other's data, and must see each change at once.
func TestHeadsAndCachesStayInScope(t *testing.T) {
	ctx := context.Background()
	pool := postgres(t)
	tokens := []string{"synthetic-token-tenant-red-000000000000000", "synthetic-token-tenant-blue-00000000000000"}
	var servers []*Server
	for i, tenant := range []string{"red", "blue"} {
		scope := ddi.Scope{Tenant: tenant, Site: "same", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
		servers = append(servers, &Server{Users: []User{{"ops", "operator", digest(tokens[i])}}, Provider: provider.Config{Scope: scope}, DB: store.DB{Scope: scope, Pool: pool}})
	}
	e, err := newEstate(servers)
	if err != nil {
		t.Fatal(err)
	}
	save := func(i, devices int) {
		s := servers[i]
		snap := ddi.Snapshot{Scope: s.Provider.Scope, Sources: []ddi.Source{{System: "x", Observed: time.Now().UTC()}}}
		for n := range devices {
			snap.Plan = append(snap.Plan, ddi.Assignment{Address: fmt.Sprintf("192.0.2.%d", n+1), Name: s.Provider.Scope.Tenant + "-host.lab.test.", Device: fmt.Sprintf("02:00:00:00:0%d:%02x", i, n)})
		}
		if err := s.DB.Do(ctx, true, func(tx *store.Tx) error { return tx.Append("ops", "refresh", fmt.Sprint(time.Now().UnixNano()), snap) }); err != nil {
			t.Fatal(err)
		}
	}
	propose := func(i int, id, address, device string) store.Work {
		s := servers[i]
		var w store.Work
		if err := s.DB.Do(ctx, true, func(tx *store.Tx) error {
			var e error
			w, e = tx.Propose(ddi.Plan{ID: id, Requester: "dev", RetireOn: "2099-01-01", Scope: s.Provider.Scope, Claim: ddi.Assignment{Address: address, Name: id + ".lab.test.", Device: device}})
			return e
		}); err != nil {
			t.Fatal(err)
		}
		return w
	}
	read := func(i int, path string) string {
		r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+tokens[i])
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	see := func(i, devices, waiting int) {
		t.Helper()
		var got []siteSummary
		json.Unmarshal([]byte(read(i, "overview")), &got)
		if len(got) != 1 || got[0].Problem != "" || got[0].Devices != devices || len(got[0].Attention) != waiting {
			t.Fatalf("tenant %d: %+v", i, got)
		}
	}
	see(0, 0, 0)
	save(0, 3)
	save(1, 5)
	for range 2 { // the second round comes from the cache
		see(0, 3, 0)
		see(1, 5, 0)
	}
	w := propose(0, "red-change-1", "192.0.2.50", "02:00:00:00:00:50")
	see(0, 3, 1)
	see(1, 5, 0)
	if x := read(1, "find?q=red"); strings.Contains(x, "red-change") || strings.Contains(x, "red-host") {
		t.Fatal("another tenant's data in a search", x)
	}
	if x := read(0, "find?q=red"); !strings.Contains(x, "red-change-1") || !strings.Contains(x, "red-host") || strings.Contains(x, "blue") {
		t.Fatal(x)
	}
	if err := servers[0].DB.Do(ctx, true, func(tx *store.Tx) error { return tx.Cancel(&w, "dev", "x") }); err != nil {
		t.Fatal(err)
	}
	see(0, 3, 0)
	f, _ := ddi.NewFreeze("freeze-01", stamp(0), stamp(time.Hour), "Blue only", "ops", time.Now())
	if err := servers[1].DB.Do(ctx, true, func(tx *store.Tx) error { return tx.Append("ops", "freeze", "f", f) }); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(0, "overview"), "Blue only") || !strings.Contains(read(1, "overview"), "Blue only") {
		t.Fatal("freeze shown at the wrong tenant")
	}
	heads, err := store.Heads(ctx, []store.DB{servers[0].DB, servers[1].DB, servers[0].DB})
	if err != nil || heads[0].Saved != heads[2].Saved || heads[0].Work != heads[2].Work || heads[0].Saved == heads[1].Saved || heads[1].Work != 0 || len(heads[0].Freezes) != 0 || len(heads[1].Freezes) != 1 {
		t.Fatal(heads, err)
	}
	save(0, 4)
	see(0, 4, 0)
	see(1, 5, 0)
	// A device that zonectl published counts, whether or not the plan has it.
	for n, address := range []string{"192.0.2.51", "192.0.2.2"} {
		w := propose(0, fmt.Sprintf("red-change-%d", n+2), address, fmt.Sprintf("02:00:00:00:00:5%d", n+1))
		if err := servers[0].DB.Do(ctx, true, func(tx *store.Tx) error { return tx.Transition(&w, "ops", "awaiting-observation") }); err != nil {
			t.Fatal(err)
		}
		see(0, 5, n+1)
	}
	// One that stopped before its records does not.
	w = propose(0, "red-change-9", "192.0.2.59", "02:00:00:00:00:59")
	if err := servers[0].DB.Do(ctx, true, func(tx *store.Tx) error { return tx.Transition(&w, "ops", "reserving") }); err != nil {
		t.Fatal(err)
	}
	see(0, 5, 3)
}
