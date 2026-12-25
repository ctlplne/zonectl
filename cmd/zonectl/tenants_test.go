// SPDX-License-Identifier: BUSL-1.1

//go:build lab

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// Run with ./lab/tenants in the verified service container. Share one database
// connection to force transaction-local scope changes across every request.
func TestOverlappingSites(t *testing.T) {
	if os.Getenv("ZONECTL_ISOLATED") != "yes" {
		t.Fatal("run via ./lab/tenants")
	}
	cfg, e := os.ReadFile("/run/zc/config")
	if e != nil {
		t.Fatal(e)
	}
	var base Server
	if json.Unmarshal(cfg, &base) != nil || base.Provider.Validate() != nil || base.Provider.API != "127.0.0.1:8082" || base.Provider.Socket != "/run/zc/readonly.sock" {
		t.Fatal("expected the read-only lab filter")
	}
	ctx := context.Background()
	pool, e := pgxpool.New(ctx, "host=/var/run/postgresql user=zonectl_runtime dbname=zonectl sslmode=disable pool_max_conns=1")
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	type site struct {
		s      *Server
		tokens map[string]string
		owner  string
	}
	newSite := func(scope ddi.Scope, owner string) site {
		s := &Server{Provider: base.Provider, Delegated: base.Delegated, DB: store.DB{Scope: scope, Pool: pool}}
		s.Provider.Scope = scope
		x := site{s, map[string]string{}, owner}
		for _, role := range []string{"requester", "approver", "operator"} {
			token := rand.Text() + rand.Text()
			x.tokens[role] = token
			s.Users = append(s.Users, User{role, role, fmt.Sprintf("%x", sha256.Sum256([]byte(token)))})
		}
		return x
	}
	call := func(x site, role, path, body string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequest(method, "http://"+endpoint+"/v1/"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+x.tokens[role])
		w := httptest.NewRecorder()
		x.s.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, w.Code, want)
		}
		return w.Body.String()
	}
	scope := base.Provider.Scope
	scope.Tenant = "red-" + rand.Text()
	a := newSite(scope, "Owner-red")
	scope.Tenant = "blue-" + rand.Text()
	b := newSite(scope, "Owner-blue")
	b.tokens["foreign"] = a.tokens["operator"]
	call(b, "foreign", "history", "", 401)
	const csv = "address,name,device,owner\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,"
	const id = "same-printer"
	const sheet = `{"Block":"site","Bits":32,"Used":"","Excluded":"","Target":"198.51.100.0/24","TargetUsed":""}`
	checkClaim := func(x site, expected bool) {
		t.Helper()
		var estimate capacityReport
		body := call(x, "operator", "capacity", sheet, 200)
		if json.Unmarshal([]byte(body), &estimate) != nil || estimate.Mode != "site" || estimate.Blocked != "65" {
			t.Fatal("wrong site estimate")
		}
		seen := false
		for _, move := range estimate.Moves {
			if move.From == "192.0.2.50" && move.To == "198.51.100.50" {
				seen = true
			}
		}
		if seen != expected {
			t.Fatal("missing claim or another tenant's allocation appeared in capacity preview")
		}
	}
	var jobs []store.Work
	for _, x := range []site{a, b} {
		for _, bad := range []string{"", "owner,extra", "owner\n192.0.2.46,partial", "owner\n203.0.113.2,other.lab.test,02:00:00:00:00:44,owner"} {
			call(x, "operator", "refresh", csv+bad, 400)
		}
		if strings.TrimSpace(call(x, "operator", "history", "", 200)) != "[]" {
			t.Fatal("history was not blank")
		}
		duplicate := csv + x.owner + "\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,duplicate"
		if !strings.Contains(call(x, "operator", "preview", duplicate, 200), "Duplicate 192.0.2.45") {
			t.Fatal("duplicate not shown")
		}
		call(x, "operator", "refresh", csv+x.owner, 200)
		checkClaim(x, false)
		body, _ := json.Marshal(proposal{ID: id, Request: ddi.Request{Name: "printer-07.lab.test", Device: "02:00:00:00:00:07", Owner: x.owner, Reason: "new device", RetireOn: "2099-01-01"}})
		var w store.Work
		if json.Unmarshal([]byte(call(x, "requester", "request", string(body), 200)), &w) != nil || w.Plan.Claim.Address != "192.0.2.50" || w.Plan.Scope != x.s.Provider.Scope {
			t.Fatal("wrong proposal")
		}
		jobs = append(jobs, w)
		checkClaim(x, true)
	}
	t.Log("PASS protected claims appear only in the allocating tenant's move preview")
	rollback := errors.New("undo isolated claim fixture")
	err := b.s.DB.Do(ctx, true, func(tx *store.Tx) error {
		plan := jobs[1].Plan
		if err := tx.RequireClaim(plan); err != nil {
			return err
		}
		different := plan
		different.Claim.Address = "192.0.2.51"
		if tx.RequireClaim(different) == nil {
			return errors.New("accepted a claim for another address")
		}
		if _, err := tx.Exec(ctx, "DELETE FROM zonectl.claims WHERE change_id=$1", id); err != nil {
			return err
		}
		if tx.RequireClaim(plan) == nil {
			return errors.New("accepted a work item without allocation protection")
		}
		return rollback
	})
	if err != rollback {
		t.Fatal(err)
	}
	t.Log("PASS missing and mismatched claim protection rejected inside a rolled-back transaction")
	approval := func(rev string) string {
		body, _ := json.Marshal(decision{ID: id, Revision: rev})
		return string(body)
	}
	call(b, "approver", "approve", approval(jobs[0].Revision), 409)
	call(a, "approver", "approve", approval(jobs[0].Revision), 200)
	call(a, "operator", "apply", approval(jobs[0].Revision), 403)
	for i, x := range []site{a, b} {
		other := []site{b, a}[i]
		var result inventoryResults
		if json.Unmarshal([]byte(call(x, "operator", "search?q="+other.owner, "", 200)), &result) != nil || len(result.Entries) != 0 || result.Matches != 0 {
			t.Fatal("foreign tenant owner appeared in search")
		}
		for _, path := range []string{"inventory", "changes", "history", "evidence?id=" + id, "export", "search?q=192.0.2.0%2F24"} {
			body := call(x, "operator", path, "", 200)
			if !strings.Contains(body, x.owner) || strings.Contains(body, other.owner) || strings.Contains(body, other.s.Provider.Scope.Tenant) {
				t.Fatalf("%s leaked or dropped data", path)
			}
			if path == "export" {
				var out Bundle
				if json.Unmarshal([]byte(body), &out) != nil || len(out.Ownership) != 1 || out.Ownership[0].State != []string{"approved", "proposed"}[i] || len(out.History) != 4-i {
					t.Fatal("exported events or job state did not match")
				}
			}
		}
	}
	t.Log("PASS tenant tokens, invalid and duplicate CSV, overlapping claims, independent approvals, inventory, evidence, and full export")
	for _, field := range []string{"Site", "View", "Domain", "SubnetID"} {
		scope = a.s.Provider.Scope
		switch field {
		case "Site":
			scope.Site += "2"
		case "View":
			scope.View += "2"
		case "Domain":
			scope.Domain += "2"
		case "SubnetID":
			scope.SubnetID++
		}
		another := newSite(scope, "other")
		for _, path := range []string{"history", "changes"} {
			if strings.TrimSpace(call(another, "operator", path, "", 200)) != "[]" {
				t.Fatalf("%s change exposed previous %s", field, path)
			}
		}
		if !strings.Contains(call(another, "operator", "search?q=printer", "", 200), `"Entries":[]`) {
			t.Fatalf("search crossed %s", field)
		}
		call(another, "operator", "evidence?id="+id, "", 404)
		call(another, "operator", "export", "", 409)
	}
}
