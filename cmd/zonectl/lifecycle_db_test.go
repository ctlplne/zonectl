// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zonectl/internal/provider"
	"zonectl/internal/standin"
	"zonectl/internal/store"
)

// Until the first write, someone can still give the address away in the plan
// that another product keeps.
func TestExternalPlanIsReadUntilTheFirstWrite(t *testing.T) {
	b := newBench(t)
	plan := &standin.Plan{Product: "infoblox", User: "reader", Password: "synthetic", Space: "Lab Space", Network: "192.0.2.0/24", Pools: [][2]string{{"192.0.2.100", "192.0.2.149"}},
		Addresses: []standin.Address{{IP: "192.0.2.45", Name: "plotter.lab.test", MAC: "02:00:00:00:00:45", Owner: "Facilities"}}}
	srv := httptest.NewServer(plan)
	defer srv.Close()
	cred := filepath.Join(t.TempDir(), "cred")
	if err := os.WriteFile(cred, []byte(`{"Username":"reader","Password":"synthetic"}`), 0600); err != nil {
		t.Fatal(err)
	}
	b.Provider.External = &provider.External{Product: "infoblox", URL: srv.URL + "/wapi/v2.12", Space: "Lab Space", OwnerField: "Owner", CredentialFile: cred}
	save := func() {
		t.Helper()
		var now planReport
		b.do("netops", "plan", nil, 200, &now)
		b.do("netops", "plan", obj{"Revision": now.Plan.Revision}, 200, nil)
	}
	save()
	w := b.approved("printer-07-001", "07")
	decision := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	b.mu.Lock()
	b.keaNo = "config-test"
	b.mu.Unlock()
	if got := b.do("netops", "apply", decision, 409, nil); !strings.Contains(got, "refused by the test") || b.state(w.Plan.ID) != "reserving" {
		t.Fatal(got, b.state(w.Plan.ID))
	}
	b.mu.Lock()
	b.keaNo = ""
	b.mu.Unlock()
	mine := plan.Addresses
	plan.Addresses = append(mine[:1:1], standin.Address{IP: "192.0.2.50", Name: "camera.lab.test", MAC: "02:00:00:00:00:99", Owner: "Security"})
	if got := b.do("netops", "apply", decision, 409, nil); !strings.Contains(got, "Infoblox changed since the saved plan") || b.keaSets != 0 {
		t.Fatal("wrote over an address that the plan gave away", got, b.keaSets)
	}
	save() // Now the operator has seen it, and the address still has another owner.
	if b.do("netops", "apply", decision, 409, nil); b.keaSets != 0 || b.values("printer-07.lab.test.") != "" {
		t.Fatal("wrote over an address of another device", b.keaSets)
	}
	plan.Addresses = mine
	save()
	b.do("netops", "apply", decision, 200, &w)
	if w.State != "awaiting-observation" || b.keaSets != 1 {
		t.Fatal(w.State, b.keaSets)
	}
	// Once something is written, an outage of that product does not strand it.
	x := b.approved("printer-08-001", "08")
	b.cloud.Set(func(s *standin.Server) { s.Before = func(string) error { return os.ErrClosed } })
	decision = obj{"ID": x.Plan.ID, "Revision": x.Revision}
	b.do("netops", "apply", decision, 409, nil)
	b.cloud.Set(func(s *standin.Server) { s.Before = nil })
	srv.Close()
	b.do("netops", "apply", decision, 200, &x)
	if x.State != "awaiting-observation" {
		t.Fatal(x.State)
	}
}

// Others may have values beside ours, may clean them up, and may even have
// done a part of our work.
func TestRetirementBesideOthers(t *testing.T) {
	b := newBench(t)
	const name, reverse = "printer-07.lab.test.", "50.2.0.192.in-addr.arpa."
	back := func(values ...string) standin.Set {
		return standin.Set{Name: reverse, Type: "PTR", TTL: 20, Values: values}
	}
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	w = b.verified(w.Plan.ID, "07", "192.0.2.50")
	b.zones.Apply("2.0.192.in-addr.arpa.", []standin.Set{back()}, []standin.Set{back("old.lab.test.", name)})
	b.do("developer", "retire", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "replaced"}, 200, &w)
	decision := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	b.do("reviewer", "review", decision, 200, &w)
	// Somebody was faster with the forward record.
	b.zones.Apply("lab.test.", []standin.Set{{Name: name, Type: "A"}}, nil)
	writes := b.cloud.Writes
	b.do("netops", "withdraw", decision, 200, &w)
	left, _ := b.zones.List("2.0.192.in-addr.arpa.")
	at := func() string {
		for _, s := range left {
			if s.Name == reverse {
				return strings.Join(s.Values, " ")
			}
		}
		return ""
	}
	if w.State != "on-hold" || b.cloud.Writes != writes+1 || at() != "old.lab.test." || len(b.kea["Dhcp4"].(obj)["subnet4"].([]any)[0].(obj)["reservations"].([]any)) != 0 {
		t.Fatal(w.State, b.cloud.Writes-writes, at())
	}
	b.mu.Lock()
	b.leases = []any{}
	b.mu.Unlock()
	admin(t, b.DB.Pool, `UPDATE zonectl.events SET body=body||'{"CacheUntil":1,"LeaseUntil":0}' WHERE kind='hold'`)
	var out struct {
		store.Work
		Hold struct{ Reasons, Notes []string }
	}
	b.do("netops", "release", decision, 200, &out)
	if out.State != "retired" || len(out.Hold.Notes) != 1 || !strings.Contains(out.Hold.Notes[0], "keeps a PTR record at the reverse name (old.lab.test.)") {
		t.Fatal(out.State, out.Hold)
	}
	// The address stays out of use as long as the other record names it.
	if next := b.approved("printer-08-001", "08"); next.Plan.Claim.Address != "192.0.2.51" {
		t.Fatal("the address of a foreign name was given away", next.Plan.Claim)
	}
	b.zones.Apply("2.0.192.in-addr.arpa.", []standin.Set{back()}, nil)
	if next := b.approved("printer-09-001", "09"); next.Plan.Claim.Address != "192.0.2.50" {
		t.Fatal("a free address was left out", next.Plan.Claim)
	}
}
