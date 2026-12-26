// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
	"zonectl/internal/store"
	"zonectl/internal/unpack"
)

const officePlan = `domain,prefix,kind,name,owner,vlan,group,team,reviewers,note
office,,domain,Offices,Network team,,,,,
office,192.0.0.0/16,container,Old space,Network team,,,,,
office,192.0.2.0/24,network,Bench,Network team,20,hq,,,
office,198.18.0.0/16,container,Branches,Branch IT,,,developer,client,Handed to the branch team
office,198.18.96.0/24,network,Annex,Branch IT,,,,,
`

// planned returns a bench that looks after a network plan, with a second site
// of the same tenant on the same Kea server and one of another tenant.
func planned(t *testing.T) (*bench, *Server) {
	b := newBench(t)
	soa := "ns1.example. host.example. 1 7200 900 1209600 86400"
	b.zones.Zones["96.18.198.in-addr.arpa."] = []standin.Set{{Name: "96.18.198.in-addr.arpa.", Type: "SOA", TTL: 900, Values: []string{soa}}}
	b.cloud.Zones["ZANNEX"] = "96.18.198.in-addr.arpa."
	b.mu.Lock()
	d := b.kea["Dhcp4"].(obj)
	d["subnet4"] = append(d["subnet4"].([]any), obj{"id": 10, "subnet": "198.18.96.0/24", "valid-lifetime": 28800, "pools": []any{obj{"pool": "198.18.96.100-198.18.96.149"}}, "option-data": []any{obj{"name": "domain-name-servers", "data": "192.0.2.45"}}, "reservations": []any{}})
	b.mu.Unlock()
	annex := *b.Server
	annex.Execution, annex.Challenges = b.Execution, nil
	scope := b.Provider.Scope
	scope.Site, scope.Prefix, scope.Reverse, scope.SubnetID = "annex", "198.18.96.0/24", "96.18.198.in-addr.arpa.", 10
	cloud := *b.Provider.Cloud
	cloud.Reverse = "ZANNEX"
	annex.Provider.Scope, annex.Provider.Cloud, annex.Execution.Scope = scope, &cloud, scope
	annex.DB = store.DB{Scope: scope, Pool: b.DB.Pool}
	annex.Users = slices.DeleteFunc(slices.Clone(b.Users), func(u User) bool { return u.ID != "netops" })
	foreign := annex
	scope.Tenant, foreign.Networks = "other", "main"
	foreign.Provider.Scope, foreign.Execution.Scope, foreign.DB.Scope = scope, scope, scope
	foreign.Users = []User{{"stranger", "operator", digest("synthetic-token-for-stranger" + strings.Repeat("0", 24))}, {"their-reviewer", "approver", digest("synthetic-token-for-their-reviewer" + strings.Repeat("0", 24))}}
	b.Networks = "main"
	if _, err := newEstate([]*Server{b.Server, &annex, &foreign}); err != nil {
		t.Fatal(err)
	}
	return b, &annex
}

func (b *bench) on(s *Server) *bench {
	return &bench{Server: s, t: b.t, tokens: b.tokens}
}

func (b *bench) ask(who, id, sheet string, want int) (netRequest, string) {
	b.t.Helper()
	var out netRequest
	action := "propose"
	if id == "" {
		action = "preview"
	}
	body := obj{"Action": action, "ID": id, "Rows": sheet, "Revision": "", "Reason": "test"}
	if want != 200 {
		return out, b.do(who, "networks", body, want, nil)
	}
	return out, b.do(who, "networks", body, 200, &out)
}

func (b *bench) decide(who, action string, c netRequest, want int) string {
	b.t.Helper()
	return b.do(who, "networks", obj{"Action": action, "ID": c.ID, "Rows": "", "Revision": c.Revision, "Reason": "test"}, want, nil)
}

func (b *bench) request(who, id, sheet string) netRequest {
	b.t.Helper()
	_, raw := b.ask(who, id, sheet, 200)
	var out netRequest
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		b.t.Fatal(err)
	}
	return out
}

func (b *bench) networks(who, query string) netReport {
	b.t.Helper()
	var out netReport
	b.do(who, "networks"+query, nil, 200, &out)
	return out
}

func prefixesOf(r netReport) string {
	var out []string
	for _, e := range r.Entries {
		out = append(out, e.Prefix)
	}
	return strings.Join(out, " ")
}

func contains(t *testing.T, text, want string) {
	t.Helper()
	if !strings.Contains(text, want) {
		t.Fatalf("%q does not contain %q", text, want)
	}
}

func TestNetworkPlanLifecycle(t *testing.T) {
	b, _ := planned(t)
	if r := b.networks("netops", ""); len(r.Entries) != 0 || !strings.Contains(r.Next, "The plan is empty") || len(r.Findings) != 2 {
		t.Fatal(r)
	}
	contains(t, b.networks("developer", "").Next, "Nothing in the network plan is handed to you")
	_, got := b.ask("netops", "", "domain,prefix,site\noffice,,x", 400)
	contains(t, got, "Unknown column")
	_, got = b.ask("reviewer", "", officePlan, 409)
	contains(t, got, "Only an operator")
	if r := b.request("netops", "", officePlan); r.State != "preview" || len(r.Rows) != 5 || len(r.Notes) != 0 || len(b.networks("netops", "").Requests) != 0 {
		t.Fatal("a preview was stored or is wrong", r)
	}

	first := b.request("netops", "net-initial", officePlan)
	if first.State != "proposed" || !slices.Equal(first.May, []string{"withdraw"}) || len(b.networks("netops", "").Entries) != 0 {
		t.Fatal(first)
	}
	// The same request again is the same request, and nothing else may use its ID.
	if again := b.request("netops", "net-initial", officePlan); again.Revision != first.Revision || !again.Proposed.Equal(first.Proposed) {
		t.Fatal(again)
	}
	_, got = b.ask("netops", "net-initial", officePlan+"lab,,domain,,,,,,,\n", 409)
	contains(t, got, "used for another request")
	contains(t, b.decide("netops", "approve", first, 409), "Another person must approve")
	contains(t, b.decide("developer", "approve", first, 409), "There is no such request")
	bad := first
	bad.Revision = strings.Repeat("0", 64)
	contains(t, b.decide("reviewer", "approve", bad, 409), "exact revision")
	var sites []siteSummary
	for _, x := range b.estate.sites[:1] {
		sites = append(sites, x.summary(t.Context(), entry(x, User{ID: "reviewer", Role: "approver"}), time.Now(), nil), x.summary(t.Context(), entry(x, User{ID: "developer", Role: "requester"}), time.Now(), nil))
	}
	if a := sites[0].Attention; len(a) != 1 || a[0].State != ddi.NetworkState || a[0].Role != "approver" || len(sites[1].Attention) != 0 {
		t.Fatal(sites)
	}
	b.decide("reviewer", "approve", first, 200)
	contains(t, b.decide("reviewer", "approve", first, 409), "already decided")
	for _, who := range []string{"netops", "reviewer", "developer"} {
		if raw := b.do(who, "networks", nil, 200, nil); strings.Contains(strings.ReplaceAll(raw, `"Saved":null`, ""), "null") {
			t.Fatal(who, raw)
		}
	}

	r := b.networks("netops", "")
	if prefixesOf(r) != " 192.0.0.0/16 192.0.2.0/24 198.18.0.0/16 198.18.96.0/24" || len(r.Findings) != 0 || r.Next != "Nothing is waiting." || r.Requests[0].Decider != "reviewer" || len(r.Requests[0].May) != 0 {
		t.Fatalf("%+v", r)
	}
	if s := r.Entries[2].Sites; len(s) != 1 || s[0].Site != "bench" || s[0].Devices != 1 || s[0].Saved == nil || r.Entries[2].Hosts != "254" {
		t.Fatalf("%+v", r.Entries[2])
	}
	if got := prefixesOf(b.networks("reviewer", "?q=192.0.2.9")); got != "192.0.0.0/16 192.0.2.0/24" {
		t.Fatal(got)
	}
	if got := prefixesOf(b.networks("reviewer", "?q=vlan+20")); got != "192.0.2.0/24" {
		t.Fatal(got)
	}
	// Loading the plan's own sheet again changes nothing.
	var sheet struct{ Sheet string }
	b.do("netops", "networksheet", nil, 200, &sheet)
	_, got = b.ask("netops", "", sheet.Sheet, 409)
	contains(t, got, "changes nothing")

	// Another tenant with a plan of the same name sees nothing of this one.
	b.tokens["stranger"] = "synthetic-token-for-stranger" + strings.Repeat("0", 24)
	if r := b.on(b.estate.sites[2].Server).networks("stranger", ""); len(r.Entries) != 0 || len(r.Requests) != 0 || strings.Contains(fmt.Sprint(r), "Offices") {
		t.Fatal(r)
	}
}

func TestNetworkTeams(t *testing.T) {
	b, _ := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	// The team sees and divides its container, and nothing else.
	r := b.networks("developer", "")
	if prefixesOf(r) != "198.18.0.0/16 198.18.96.0/24" || !r.Entries[0].Ask || !r.Entries[1].Ask || r.Entries[0].Depth != 0 || len(r.Requests) != 0 {
		t.Fatalf("%+v", r)
	}
	const next = "action,domain,prefix,length,name\nnext,office,198.18.0.0/16,%d,%s"
	mine := b.request("developer", "net-cameras", fmt.Sprintf(next, 26, "Cameras"))
	if p := mine.Rows[0].After.Prefix; p != "198.18.97.0/26" {
		t.Fatal(p)
	}
	theirs := b.request("netops", "net-doors", fmt.Sprintf(next, 26, "Doors"))
	if p := theirs.Rows[0].After.Prefix; p != "198.18.97.64/26" {
		t.Fatal("an open request did not keep its network", p)
	}
	for sheet, want := range map[string]string{
		"action,domain,prefix,name\nedit,office,198.18.0.0/16,Ours":         "Only an operator, or a team",
		"action,domain,prefix,length\nnext,office,192.0.0.0/16,24":          "Only an operator, or a team",
		"action,domain,prefix,length\nnext,office,10.0.0.0/8,24":            "Only an operator, or a team",
		"domain,prefix\noffice,192.0.2.128/25":                              "Only an operator, or a team", // says nothing about the network there
		"domain,prefix\noffice,198.18.96.0/25":                              "lies inside the network 198.18.96.0/24",
		"domain,prefix\noffice,198.18.97.0/26":                              "another open request already uses addresses of 198.18.97.0/26",
		"domain,prefix,kind\nmine,,domain":                                  "Only an operator, or a team",
		"domain,prefix,kind\noffice,198.18.3.0/24,\noffice,10.0.0.0/8,":     "Only an operator, or a team",
		"action,domain,prefix,length\nsplit,office,198.18.0.0/16,17":        "Only an operator, or a team",
		"action,domain,prefix\nremove,office,198.18.96.0/24":                "Site annex still serves 198.18.96.0/24",
		"action,domain,prefix\nedit,office,198.18.96.0/24":                  "changes nothing",
		"action,domain,prefix,vlan,group\nedit,office,198.18.96.0/24,20,hq": "",
	} {
		if want == "" {
			b.ask("developer", "", sheet, 200)
			continue
		}
		_, got := b.ask("developer", "", sheet, 409)
		if !strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
			t.Error(sheet, got)
		}
	}
	// An error text names nothing that lies outside the container.
	b.decide("reviewer", "approve", b.request("netops", "net-secret", "domain,prefix,kind,name,vlan,group\nsecret,,domain,Hidden,,\nsecret,10.9.0.0/24,network,Vault,99,hq"), 200)
	wide := b.request("netops", "net-wide", "domain,prefix,kind,name\noffice,198.18.200.0/21,reserved,Merger talks")
	for sheet, want := range map[string]string{
		"domain,prefix,vlan,group\noffice,198.18.5.0/24,99,hq": "VLAN 99 of hq already carries another network. Ask the network team",
		"domain,prefix\noffice,198.18.201.0/24":                "Another open request already uses addresses of 198.18.201.0/24",
	} {
		_, got := b.ask("developer", "", sheet, 409)
		if !strings.Contains(got, want) || strings.Contains(got, "secret") || strings.Contains(got, "198.18.200.0/21") {
			t.Error(got)
		}
		_, got = b.ask("netops", "", sheet, 409)
		if !strings.Contains(got, "secret") && !strings.Contains(got, "198.18.200.0/21") {
			t.Error("the network team needs the whole text:", got)
		}
	}
	b.decide("netops", "withdraw", wide, 200)
	// The reviewer of the container decides about requests inside it. Nobody
	// decides about their own, and the reviewer cannot ask.
	contains(t, b.decide("developer", "approve", mine, 409), "Another person must approve")
	if r = b.networks("client", ""); len(r.Requests) != 2 || !slices.Equal(r.Requests[1].May, []string{"approve", "withdraw"}) || !strings.Contains(r.Next, "2 requests wait") {
		t.Fatalf("%+v", r)
	}
	_, got := b.ask("client", "", fmt.Sprintf(next, 26, "X"), 409)
	contains(t, got, "Only an operator, or a team")
	b.decide("client", "approve", mine, 200)
	if got := prefixesOf(b.networks("developer", "")); got != "198.18.0.0/16 198.18.96.0/24 198.18.97.0/26" {
		t.Fatal(got)
	}
	// Taking the container away ends the team's rights and its open requests.
	late := b.request("developer", "net-later", fmt.Sprintf(next, 27, "Later"))
	b.decide("reviewer", "approve", b.request("netops", "net-take-back", "action,domain,prefix,team,reviewers\nedit,office,198.18.0.0/16,-,-"), 200)
	contains(t, b.decide("reviewer", "approve", late, 409), "The plan changed after this request")
	contains(t, b.decide("client", "approve", late, 409), "There is no such request")
	b.decide("developer", "withdraw", late, 200)
	if r = b.networks("developer", ""); len(r.Entries) != 0 {
		t.Fatal(prefixesOf(r))
	}
}

func TestNetworkRequestsRace(t *testing.T) {
	b, _ := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	var wait sync.WaitGroup
	for i := range 8 {
		wait.Go(func() {
			body := obj{"Action": "propose", "ID": fmt.Sprintf("net-race-%d", i), "Rows": "action,domain,prefix,length\nnext,office,198.18.0.0/16,24", "Revision": "", "Reason": "race"}
			for range 40 {
				w := b.try("netops", "networks", body)
				if w.Code == 200 {
					return
				}
				if !strings.Contains(w.Body.String(), "changed at this moment") {
					t.Error(w.Code, w.Body.String())
					return
				}
			}
			t.Error("request", i, "never got through")
		})
	}
	wait.Wait()
	seen := map[string]bool{}
	open := b.networks("reviewer", "").Requests[:8]
	for _, c := range open {
		seen[c.Rows[0].After.Prefix] = true
	}
	if len(seen) != 8 {
		t.Fatal("two people were promised the same network", seen)
	}
	// Two approvals and a withdrawal at once: exactly one decision counts.
	var ok, refused int
	var mu sync.Mutex
	for i := range 9 {
		wait.Go(func() {
			who, action := "reviewer", []string{"approve", "approve", "withdraw"}[i%3]
			w := b.try(who, "networks", obj{"Action": action, "ID": open[0].ID, "Rows": "", "Revision": open[0].Revision, "Reason": "race"})
			mu.Lock()
			defer mu.Unlock()
			if w.Code == 200 {
				ok++
			} else {
				refused++
			}
		})
	}
	wait.Wait()
	if ok != 1 || refused != 8 {
		t.Fatal(ok, refused)
	}
}

// The second of two edits of one entry would undo the first, and an approval
// counts only for the plan that was compared with the sites.
func TestNetworkEditsDoNotOverwrite(t *testing.T) {
	b, _ := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	name := b.request("netops", "net-rename", "action,domain,prefix,name\nedit,office,192.0.2.0/24,Renamed")
	owner := b.request("netops", "net-owner", "action,domain,prefix,owner\nedit,office,192.0.2.0/24,New owner")
	before, err := b.readNetworks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b.decide("reviewer", "approve", name, 200)
	contains(t, b.decide("reviewer", "approve", owner, 409), "The plan changed after this request was made")
	if e := b.networks("netops", "?q=192.0.2.0/24").Entries[1]; e.Name != "Renamed" || e.Owner != "Network team" {
		t.Error(e)
	}
	b.decide("netops", "withdraw", owner, 200)
	// An unrelated approval between the comparison and the decision.
	note := b.request("netops", "net-note", "action,domain,prefix,note\nedit,office,198.18.96.0/24,Second floor")
	p := netPerson{User: User{ID: "reviewer", Role: "approver"}}
	r := httptest.NewRequest("POST", "http://"+endpoint+"/v1/networks", nil)
	old := &netState{before.seq, before.plan, append(slices.Clone(before.changes), note.NetChange)}
	if _, problem, err := b.decideNetworks(t.Context(), r, p, old, "approve", note.ID, note.Revision, ""); err != nil || !strings.Contains(problem, "changed at this moment") {
		t.Error(problem, err)
	}
	b.decide("reviewer", "approve", note, 200)
	// A request that is too large says so.
	contains(t, b.do("netops", "networks", obj{"Action": "preview", "ID": "", "Rows": strings.Repeat("x", 1<<20), "Revision": "", "Reason": ""}, 400, nil), "larger than 1 MiB")
}

func TestNetworkSplitChecksDevices(t *testing.T) {
	b, annex := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	const split = "action,domain,prefix,length\nsplit,office,192.0.2.0/24,25"
	lease := func(address string) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.leases = []any{obj{"ip-address": address, "hw-address": "02:00:00:00:00:77", "cltt": time.Now().Unix(), "valid-lft": 600, "state": 0, "subnet-id": 7}}
	}
	lease("192.0.2.128")
	_, got := b.ask("netops", "", split, 409)
	contains(t, got, "Site bench has 1 address in use that would become the first or last one of a network")
	contains(t, got, "192.0.2.128 (02:00:00:00:00:77)")
	lease("192.0.2.120")
	c := b.request("netops", "net-split-bench", split)
	if len(c.Rows) != 3 || len(c.Notes) != 2 || !strings.Contains(c.Notes[1], "192.0.2.100-192.0.2.149 crosses a new border") {
		t.Fatalf("%+v", c)
	}
	// A device that arrives between the request and its approval stops it.
	lease("192.0.2.127")
	contains(t, b.decide("reviewer", "approve", c, 409), "192.0.2.127")
	lease("192.0.2.120")
	b.decide("reviewer", "approve", c, 200)
	r := b.networks("netops", "")
	if len(r.Findings) != 1 || r.Findings[0].Where != "Site bench" || !strings.Contains(r.Findings[0].Problem, "divides 192.0.2.0/24 into 192.0.2.0/25, 192.0.2.128/25") {
		t.Fatalf("%+v", r.Findings)
	}
	b.decide("reviewer", "approve", b.request("netops", "net-merge-bench", "action,domain,prefix,name\nmerge,office,192.0.2.0/24,Bench"), 200)
	if r = b.networks("netops", ""); len(r.Findings) != 0 || !strings.Contains(prefixesOf(r), " 192.0.2.0/24 ") {
		t.Fatalf("%+v", r.Findings)
	}
	// Without an answer from the site, nobody knows which addresses are in use.
	annex.Provider.Socket = filepath.Join(t.TempDir(), "gone")
	_, got = b.ask("netops", "", "action,domain,prefix,length\nsplit,office,198.18.96.0/24,25", 409)
	contains(t, got, "Site annex did not answer completely")
	// Changes that touch no device do not need it.
	b.ask("netops", "", "action,domain,prefix,note\nedit,office,198.18.96.0/24,Second floor", 200)
}

func TestNetworkPlanLeaves(t *testing.T) {
	b, _ := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	b.request("netops", "net-open-one", "action,domain,prefix,length\nnext,office,198.18.0.0/16,24")
	raw := b.do("netops", "export", nil, 200, nil)
	contains(t, raw, "The request net-open-one to change the network plan is not decided")
	var bundle unpack.Bundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		t.Fatal(err)
	}
	files, err := unpack.Files(bundle)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := ddi.ReadNetSheet(string(files["networks.csv"]))
	if err != nil {
		t.Fatal(err)
	}
	e, err := (ddi.Networks{}).Change(steps, nil)
	if err != nil || len(e.Rows) != 5 {
		t.Fatal(err, len(e.Rows))
	}
}

func TestRenumberRehearsal(t *testing.T) {
	b, annex := planned(t)
	b.decide("reviewer", "approve", b.request("netops", "net-initial", officePlan), 200)
	b.do("developer", "renumber", obj{"Target": "198.18.96.0/24"}, 403, nil)
	b.do("netops", "renumber", obj{"Target": "192.0.2.0/25"}, 400, nil)
	var r ddi.Renumbering
	// The console reads lists, so an empty one must not be null.
	if raw := b.do("netops", "renumber", obj{"Target": "198.18.96.0/24"}, 200, &r); strings.Contains(raw, "null") {
		t.Fatal(raw)
	}
	if !r.Ready || len(r.Devices) != 1 || r.Devices[0].To != "198.18.96.45" || r.Room != 50 {
		t.Fatalf("%+v", r)
	}
	if len(r.Settings) != 2 || !strings.Contains(r.Settings[0], "Clients of site annex get domain-name-servers 192.0.2.45. Change it to 198.18.96.45") || !strings.Contains(r.Settings[1], "Clients of site bench get domain-name-servers 192.0.2.10. No planned device") {
		t.Fatal(r.Settings)
	}
	b.do("netops", "renumber", obj{"Target": "198.18.97.0/24"}, 200, &r)
	if r.Ready || !strings.Contains(strings.Join(r.Problems, " "), "No site of zonectl serves 198.18.97.0/24") || !strings.Contains(strings.Join(r.Notes, " "), "The network plan does not have 198.18.97.0/24 yet") {
		t.Fatalf("%+v", r)
	}
	b.do("netops", "renumber", obj{"Target": "198.18.96.0/25"}, 200, &r)
	// Its records and settings count all the same.
	if r.Ready || !strings.Contains(strings.Join(r.Problems, " "), "Site annex serves 198.18.96.0/24, which shares addresses") || !strings.Contains(strings.Join(r.Problems, " "), "Site annex has no complete saved data, so its records and settings could not be searched") {
		t.Fatalf("%+v", r)
	}
	annex.Provider.Socket = filepath.Join(t.TempDir(), "gone")
	b.do("netops", "renumber", obj{"Target": "198.18.96.0/24"}, 200, &r)
	if r.Ready || !strings.Contains(strings.Join(r.Problems, " "), "Site annex did not answer completely") {
		t.Fatalf("%+v", r)
	}
	annex.Users = nil
	b.do("netops", "renumber", obj{"Target": "198.18.96.0/24"}, 200, &r)
	if r.Ready || !strings.Contains(strings.Join(r.Problems, " "), "you have no role there") {
		t.Fatalf("%+v", r)
	}
}

// One device cannot be held by two sites of a routing domain, and the refusal
// says so without naming the other site.
func TestNetworkSitesShareNoDevice(t *testing.T) {
	b, annex := planned(t)
	b.approved("printer-07-001", "07")
	annex.Delegated = ddi.Range{First: "198.18.96.50", Last: "198.18.96.59"}
	annex.Users = append(annex.Users, User{"developer", "requester", digest(b.tokens["developer"])})
	a := b.on(annex)
	a.do("netops", "refresh", "address,name,device,owner\n198.18.96.60,door.lab.test,02:00:00:00:00:60,Facilities\n", 200, nil)
	request := obj{"Name": "printer-17.lab.test", "Device": "02:00:00:00:00:07", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}
	got := a.do("developer", "request", obj{"ID": "printer-17-001", "Request": request}, 409, nil)
	contains(t, got, "Another site in this routing domain holds this device. Retire it there first.")
	if strings.Contains(got, "bench") {
		t.Error(got)
	}
	got = a.do("developer", "bulk", obj{"Action": "submit", "Batch": "batch-0001", "Rows": "name,device,owner,reason,retire_on\ndoor-1.lab.test,02:00:00:00:00:61,F,r,2099-01-01\nprinter-17.lab.test,02:00:00:00:00:07,F,r,2099-01-01\n", "Revision": ""}, 409, nil)
	contains(t, got, "Nothing was claimed. printer-17.lab.test: another site")
	request["Device"] = "02:00:00:00:00:17"
	a.do("developer", "request", obj{"ID": "printer-17-002", "Request": request}, 200, nil)
}
