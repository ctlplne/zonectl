// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
	"zonectl/internal/unpack"
)

// leaving returns the files of an export.
func (b *bench) leaving() map[string]string {
	b.t.Helper()
	var bundle unpack.Bundle
	b.do("netops", "export", nil, 200, &bundle)
	files, err := unpack.Files(bundle)
	if err != nil {
		b.t.Fatal(err)
	}
	out := map[string]string{}
	for name, raw := range files {
		out[name] = string(raw)
	}
	return out
}

func (b *bench) subnet() map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.kea["Dhcp4"].(map[string]any)["subnet4"].([]any)[0].(map[string]any)
}

func (b *bench) refuseKea(command string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.keaNo = command
}

func (b *bench) kept() (sets, files int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.keaSets, b.keaKept
}

func option(sub map[string]any, name string) string {
	for _, x := range sub["option-data"].([]any) {
		if m := x.(map[string]any); m["name"] == name {
			return m["data"].(string)
		}
	}
	return ""
}

func preview(sheet string) obj {
	return obj{"Action": "preview", "ID": "", "Of": "", "Rows": sheet, "Revision": "", "Reason": "", "Until": ""}
}

func TestDHCPSettingsLifecycle(t *testing.T) {
	b := newBench(t)
	r := b.zone("client", "?q=DHCP")
	var got []string
	for _, s := range r.Sets {
		got = append(got, s.Shown+"="+strings.Join(s.Values, "+")+" "+s.Keeper)
	}
	if !slices.Equal(got, []string{"domain-name=lab.test ", "domain-name-servers=192.0.2.10 ", "lease-time=28800 ", "pool=192.0.2.100 - 192.0.2.149 "}) {
		t.Fatalf("%q", got)
	}
	b.mu.Lock()
	b.kea["Dhcp4"].(map[string]any)["option-data"] = []any{map[string]any{"name": "routers", "data": "192.0.2.1"}}
	b.leases = []any{map[string]any{"ip-address": "192.0.2.149", "hw-address": "02:00:00:00:00:99", "cltt": time.Now().Unix(), "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	if r = b.zone("client", "?q=routers"); len(r.Sets) != 1 || !r.Sets[0].General || r.Sets[0].Keeper != "" {
		t.Fatalf("%+v", r.Sets)
	}
	// Two people asked for devices. One of them has not been carried out.
	b.approved("printer-07-001", "07")
	const sheet = "name,type,value\npool,DHCP,192.0.2.100 - 192.0.2.140\nlease-time,DHCP,3600\nntp-servers,DHCP,192.0.2.5\nntp-servers,DHCP,192.0.2.6"
	p := b.records("developer", preview(sheet))
	text := strings.Join(slices.Concat(p.Notes, p.Views), "\n")
	for _, want := range []string{"One device has an address that leaves the pools now.", "ask for them again afterwards: printer-07-001.", "at the latest after 8 hours"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %q", want, text)
		}
	}
	// Kea itself judges what zonectl cannot know, and before anyone approves.
	b.refuseKea("config-test")
	contains(t, b.do("developer", "records", preview(sheet), 409, nil), "The DHCP server did not pass a test of these settings. Kea refused config-test: refused by the test.")
	b.refuseKea("")
	c := b.askRecords("developer", "rec-dhcp-01", sheet)
	b.records("reviewer", step("approve", c))
	// A change that stopped between two writes rests on the settings of its request.
	b.refuseKea("config-write")
	contains(t, b.do("netops", "apply", obj{"ID": "printer-07-001", "Revision": b.revision("printer-07-001")}, 409, nil), "config-write")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "The device change printer-07-001 stopped partway and rests on the present DHCP settings. Finish it first.")
	b.refuseKea("")
	b.do("netops", "apply", obj{"ID": "printer-07-001", "Revision": b.revision("printer-07-001")}, 200, nil)
	// The settings arrive, but the file does not. Nothing counts as done then.
	b.refuseKea("config-write")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "uses the new settings, but could not keep them for its next start")
	sets, files := b.kept()
	if x := b.recordList("netops").Requests[0]; x.State != "publishing" || !slices.Equal(x.May, []string{"apply"}) {
		t.Fatalf("%+v", x)
	}
	b.refuseKea("")
	if c = b.records("netops", step("apply", c)); c.State != "verified" || !strings.HasPrefix(c.Next, "The DHCP server works with the approved settings. Devices that already have an address can keep the older settings until ") || c.Answers[0].Server != "DHCP server" {
		t.Fatalf("%+v", c)
	}
	if s, f := b.kept(); s != sets || f != files+1 {
		t.Fatal("repeated a write", s-sets, f-files)
	}
	sub := b.subnet()
	if sub["valid-lifetime"] != float64(3600) || option(sub, "ntp-servers") != "192.0.2.5, 192.0.2.6" || option(sub, "domain-name") != "lab.test" || len(sub["reservations"].([]any)) != 1 {
		t.Fatal(sub)
	}
	// Whoever leaves takes the new options along.
	if out := b.leaving(); !strings.Contains(out["kea-dhcp4.json"], `"data": "192.0.2.5, 192.0.2.6",
            "name": "ntp-servers"`) || strings.Contains(out["REVIEW.txt"], "ntp-servers") {
		t.Error(out["kea-dhcp4.json"], out["REVIEW.txt"])
	}
	// An option that every device gets unasked is more than its data.
	always := func(on bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, x := range b.kea["Dhcp4"].(map[string]any)["subnet4"].([]any)[0].(map[string]any)["option-data"].([]any) {
			if o := x.(map[string]any); o["name"] == "ntp-servers" && on {
				o["always-send"] = true
			} else {
				delete(o, "always-send")
			}
		}
	}
	always(true)
	contains(t, b.leaving()["REVIEW.txt"], "The option ntp-servers stands in kea-dhcp4.json, but not completely: the server sends it to devices that do not ask for it as well (always-send).")
	always(false)
	if until := time.Until(*c.CacheUntil); until < 7*time.Hour || until > 8*time.Hour+time.Minute {
		t.Error("devices can keep the older settings for", until)
	}
	// Repeating it writes nothing. Someone else's edit stops the way back.
	b.records("netops", step("apply", c))
	if s, _ := b.kept(); s != sets {
		t.Error("published twice")
	}
	undo := obj{"Action": "undo", "ID": "rec-dhcp-02", "Of": "rec-dhcp-01", "Rows": "", "Revision": "", "Reason": "Wrong pool", "Until": ""}
	b.mu.Lock()
	b.keaNo = "config-get"
	b.mu.Unlock()
	contains(t, b.do("developer", "records", undo, 409, nil), "The present settings of type DHCP are unknown: Kea refused config-get")
	if r = b.zone("client", ""); len(r.Problems) != 1 || !strings.HasPrefix(r.Problems[0], "Settings of type DHCP could not be read.") || r.Total != 5 {
		t.Fatalf("%+v", r)
	}
	b.refuseKea("")
	back := b.records("developer", undo)
	b.records("reviewer", step("approve", back))
	if back = b.records("netops", step("apply", back)); back.State != "verified" {
		t.Fatalf("%+v", back)
	}
	if sub = b.subnet(); sub["valid-lifetime"] != float64(28800) || option(sub, "ntp-servers") != "" || len(sub["pools"].([]any)) != 1 || sub["pools"].([]any)[0].(map[string]any)["pool"] != "192.0.2.100 - 192.0.2.149" {
		t.Fatal(sub)
	}
	if raw := b.do("netops", "history", nil, 200, nil); strings.Count(raw, `the DHCP settings for the next start`) != 3 {
		t.Error("the history lacks what Kea had to keep")
	}
}

func (b *bench) revision(id string) string {
	b.t.Helper()
	var list []struct {
		Revision string
		Plan     struct{ ID string }
	}
	b.do("netops", "changes", nil, 200, &list)
	for _, w := range list {
		if w.Plan.ID == id {
			return w.Revision
		}
	}
	b.t.Fatal("no change", id)
	return ""
}

// While the DHCP server is silent, records change as ever and requests that
// wrote nothing can be cancelled.
func TestSettingsWhileTheServerIsSilent(t *testing.T) {
	b := newBench(t)
	c := b.askRecords("developer", "rec-dhcp-11", "name,type,value\nrouters,DHCP,192.0.2.1")
	d := b.askRecords("developer", "rec-dhcp-12", "name,type,value\nrouters,DHCP,192.0.2.2")
	b.records("reviewer", step("approve", c))
	b.refuseKea("config-get")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "are unknown: Kea refused config-get")
	contains(t, b.do("reviewer", "records", step("approve", d), 409, nil), "are unknown")
	if d = b.records("developer", step("cancel", d)); d.State != "cancelled" {
		t.Fatal(d.State)
	}
	web := b.askRecords("developer", "rec-web-11", "name,type,value\nweb,A,192.0.2.80")
	b.records("reviewer", step("approve", web))
	if web = b.records("netops", step("apply", web)); web.State != "verified" {
		t.Fatalf("%+v", web)
	}
	b.refuseKea("")
	if c = b.records("netops", step("apply", c)); c.State != "verified" || option(b.subnet(), "routers") != "192.0.2.1" {
		t.Fatalf("%+v", c)
	}
	// An end that was approved comes by itself, and Kea keeps it as well.
	x := b.records("developer", obj{"Action": "propose", "ID": "rec-dhcp-13", "Of": "", "Rows": "name,type,value\nrouters,DHCP,192.0.2.3", "Revision": "", "Reason": "Works on the router", "Until": stamp(time.Hour)})
	b.records("reviewer", step("approve", x))
	b.records("netops", step("apply", x))
	_, files := b.kept()
	if err := b.recordsDue(t.Context(), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, now := b.kept(); option(b.subnet(), "routers") != "192.0.2.1" || now != files+1 {
		t.Fatal(option(b.subnet(), "routers"), now-files)
	}
}

// Kea keeps its new settings before the next part of the change begins, because
// that part may never come.
func TestSettingsAndRecordsInOneChange(t *testing.T) {
	b := newBench(t)
	c := b.askRecords("developer", "rec-mixed-01", "name,type,ttl,value\nrouters,DHCP,,192.0.2.1\nrouter,A,60,192.0.2.1")
	b.records("reviewer", step("approve", c))
	b.cloud.Set(func(s *standin.Server) { s.Before = func(string) error { return errors.New("down") } })
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "The DNS provider gave no clear answer")
	if sets, files := b.kept(); sets != 1 || files != 1 || option(b.subnet(), "routers") != "192.0.2.1" {
		t.Fatal(sets, files)
	}
	b.cloud.Set(func(s *standin.Server) { s.Before = nil })
	if c = b.records("netops", step("apply", c)); c.State != "verified" || !strings.HasPrefix(c.Next, "The authoritative servers and the resolver answer as approved. Devices that already have an address") || len(c.Answers) != 3 {
		t.Fatalf("%+v", c)
	}
	if sets, _ := b.kept(); sets != 1 {
		t.Fatal("wrote the DHCP settings again")
	}
	// A longer life of the same settings writes nothing at all.
	x := obj{"Action": "propose", "ID": "rec-mixed-02", "Of": "", "Rows": "name,type,value\nntp-servers,DHCP,192.0.2.5", "Revision": "", "Reason": "test", "Until": stamp(time.Hour)}
	c = b.records("developer", x)
	b.records("reviewer", step("approve", c))
	b.records("netops", step("apply", c))
	sets, files := b.kept()
	x["ID"], x["Until"] = "rec-mixed-03", stamp(3*time.Hour)
	if c = b.records("developer", x); c.Prolongs != "rec-mixed-02" {
		t.Fatalf("%+v", c)
	}
	b.records("reviewer", step("approve", c))
	c = b.records("netops", step("apply", c))
	if s, f := b.kept(); c.State != "verified" || s != sets || f != files {
		t.Fatal(c.State, s-sets, f-files)
	}
}

// A retirement goes on although the subnet got other settings after its approval.
func TestRetireAfterAnotherSetting(t *testing.T) {
	b := newBench(t)
	job := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": "printer-07-001", "Revision": job.Revision}, 200, nil)
	now := time.Now().Unix()
	b.mu.Lock()
	b.leases = []any{map[string]any{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": now - 5, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	b.do("client", "observe", obj{"ID": "printer-07-001", "Revision": job.Revision, "Location": "bench/internal", "Device": "02:00:00:00:00:07", "Address": "192.0.2.50", "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": "192.0.2.50", "Reverse": "printer-07.lab.test",
		"Lifetime": 28800, "Bound": now - 20, "Renewed": now - 5, "Queried": now}, 200, nil)
	var w struct{ Revision string }
	b.do("developer", "retire", obj{"ID": "printer-07-001", "Revision": job.Revision, "Reason": "Replaced"}, 200, &w)
	b.do("reviewer", "review", obj{"ID": "printer-07-001", "Revision": w.Revision}, 200, nil)
	c := b.askRecords("developer", "rec-dhcp-21", "name,type,value\nntp-servers,DHCP,192.0.2.5")
	b.records("reviewer", step("approve", c))
	b.records("netops", step("apply", c))
	contains(t, b.do("netops", "withdraw", obj{"ID": "printer-07-001", "Revision": w.Revision}, 200, nil), "on-hold")
	if raw := b.do("netops", "release", obj{"ID": "printer-07-001", "Revision": w.Revision}, 200, nil); !strings.Contains(raw, "Wait for Kea to reclaim the lease") {
		t.Fatal(raw)
	}
}

// zoneAPI is the part of a resolver's interface that forwarding needs.
type zoneAPI struct {
	zones map[string]map[string]any
	allow []string
	gone  bool
	down  string // requests with this method fail
}

func (r *zoneAPI) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	path := strings.TrimPrefix(q.URL.Path, "/api/v1/servers/localhost")
	name := strings.TrimPrefix(path, "/zones/")
	switch {
	case r.gone, q.Method == r.down:
		w.WriteHeader(500)
	case path == "/cache/flush":
		w.Write([]byte(`{"count":2,"result":"Flushed cache."}`))
	case path == "/config/allow-from":
		json.NewEncoder(w).Encode(map[string]any{"name": "allow-from", "type": "ConfigSetting", "value": r.allow})
	case path == "/zones" && q.Method == "GET":
		list := []any{}
		for _, z := range r.zones {
			list = append(list, z)
		}
		json.NewEncoder(w).Encode(list)
	case path == "/zones" || q.Method == "PUT":
		var in map[string]any
		json.NewDecoder(q.Body).Decode(&in)
		r.zones[in["name"].(string)] = in
		w.WriteHeader(204)
	case q.Method == "DELETE":
		delete(r.zones, name)
		w.WriteHeader(204)
	}
}

func TestForwardingLifecycle(t *testing.T) {
	b := newBench(t)
	api := &zoneAPI{zones: map[string]map[string]any{"lab.test.": {"name": "lab.test.", "kind": "Forwarded", "recursion_desired": false, "servers": []string{"192.0.2.10:5300"}}}, allow: []string{"192.0.2.0/24"}}
	web := httptest.NewServer(api)
	t.Cleanup(web.Close)
	b.Provider.Access = &provider.ResolverAPI{API: strings.TrimPrefix(web.URL, "http://"), KeyFile: b.Provider.Cloud.CredentialFile}
	const sheet = "name,type,value\ncorp.example,FORWARD,resolver 198.51.100.53"
	contains(t, b.do("developer", "records", preview(sheet), 409, nil), "An operator can allow it with Forwarding in the site configuration")
	b.Provider.Access.Forwarding = true
	if r := b.zone("client", "?q=forward"); len(r.Sets) != 1 || r.Sets[0].Shown != "lab.test." || r.Sets[0].Keeper != "the configuration of the resolver" {
		t.Fatalf("%+v", r.Sets)
	}
	c := b.askRecords("developer", "rec-fwd-01", sheet)
	b.records("reviewer", step("approve", c))
	if c = b.records("netops", step("apply", c)); c.State != "verified" || c.Next != "The resolver works with the approved settings." || c.Answers[0].Server != "resolver 192.0.2.10:53" {
		t.Fatalf("%+v", c)
	}
	var out ddi.Explained
	b.do("client", "explain?name=www.corp.example.", nil, 200, &out)
	if i := slices.IndexFunc(out.Steps, func(s ddi.ExplainStep) bool { return s.Part == "Forwarding" }); i < 0 || !strings.Contains(out.Steps[i].Text, "the resolver asks 198.51.100.53:53. developer asked for it and reviewer approved it: test.") {
		t.Fatalf("%+v", out)
	}
	if r := b.zone("client", "?q=corp.example"); len(r.Sets) != 1 || r.Sets[0].Keeper != "" {
		t.Fatalf("%+v", r.Sets)
	}
	// A resolver that gets no answer from these servers leaves it unverified.
	b.dnsDown.Store(true)
	d := b.askRecords("developer", "rec-fwd-02", "name,type,value\ncorp.example,FORWARD,resolver 198.51.100.54")
	b.records("reviewer", step("approve", d))
	if d = b.records("netops", step("apply", d)); d.State != "published" || !strings.Contains(d.Answers[0].Problem, "gets no usable answer from them") {
		t.Fatalf("%+v", d)
	}
	b.dnsDown.Store(false)
	if d = b.records("client", step("check", d)); d.State != "verified" {
		t.Fatalf("%+v", d)
	}
	// A removal that failed takes nothing from us, so the step can be repeated.
	e := b.askRecords("developer", "rec-fwd-04", "action,name,type\ndelete,corp.example,FORWARD")
	b.records("reviewer", step("approve", e))
	api.down = "DELETE"
	contains(t, b.do("netops", "records", step("apply", e), 409, nil), "gave no clear answer")
	if r := b.zone("client", "?q=corp.example"); len(r.Sets) != 1 || r.Sets[0].Keeper != "" {
		t.Fatalf("%+v", r.Sets)
	}
	api.down = ""
	if e = b.records("netops", step("apply", e)); e.State != "verified" {
		t.Fatalf("%+v", e)
	}
	// Servers that look further arrive in two steps. Nobody may leave it at the first.
	f := b.askRecords("developer", "rec-fwd-05", "name,type,value\n.,FORWARD,resolver 198.51.100.55")
	b.records("reviewer", step("approve", f))
	api.down = "PUT"
	contains(t, b.do("netops", "records", step("apply", f), 409, nil), "gave no clear answer")
	contains(t, b.do("reviewer", "records", step("cancel", f), 409, nil), "The resolver asks the new servers for all other names already, but as if they held the zone themselves. Publish this change again, which finishes it.")
	api.down = ""
	if f = b.records("netops", step("apply", f)); f.State != "verified" || api.zones["."]["recursion_desired"] != true {
		t.Fatalf("%+v %+v", f, api.zones["."])
	}
	// Whoever leaves takes the servers and the networks along.
	files := b.leaving()
	contains(t, files["resolver/forward-zones.txt"], "\n+.=198.51.100.55:53\nlab.test.=192.0.2.10:5300\n")
	contains(t, files["resolver/allow-from.txt"], "\n192.0.2.0/24\n")
	b.do("developer", "forget", obj{"Name": "www.corp.example"}, 403, nil)
	b.do("netops", "forget", obj{"Name": "a b"}, 400, nil)
	contains(t, b.do("netops", "forget", obj{"Name": "www.corp.example"}, 200, nil), `"Entries":2`)
	contains(t, b.do("netops", "history", nil, 200, nil), `"cache-cleared"`)
	api.gone = true
	b.do("netops", "forget", obj{"Name": "www.corp.example"}, 503, nil)
	contains(t, b.do("developer", "records", obj{"Action": "undo", "ID": "rec-fwd-03", "Of": "rec-fwd-02", "Rows": "", "Revision": "", "Reason": "back", "Until": ""}, 409, nil), "of type FORWARD are unknown")
	if r := b.zone("client", ""); len(r.Problems) != 2 {
		t.Fatalf("%+v", r.Problems)
	}
	contains(t, b.do("netops", "export", nil, 200, nil), "The list of servers that the resolver asks could not be read and is missing here.")
	b.Provider.Access = nil
	contains(t, b.do("netops", "export", nil, 200, nil), "Which networks may ask it and which servers it asks is not exported.")
	b.do("netops", "forget", obj{"Name": "www.corp.example"}, 409, nil)
}

func TestExplainDeviceThroughTheService(t *testing.T) {
	b := newBench(t)
	job := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": "printer-07-001", "Revision": job.Revision}, 200, nil)
	ask := func(query, result, step string) {
		t.Helper()
		var out ddi.Explained
		b.do("client", "explain?"+query, nil, 200, &out)
		if out.Type != ddi.DHCPType || !strings.Contains(out.Result, result) || !slices.ContainsFunc(out.Steps, func(s ddi.ExplainStep) bool { return strings.Contains(s.Text, step) }) {
			t.Fatalf("%s: %+v", query, out)
		}
	}
	ask("name=02:00:00:00:00:07", "02:00:00:00:00:07 has no address now. When it asks, it gets 192.0.2.50, which is reserved for it.", "developer asked for it with printer-07-001: test.")
	b.mu.Lock()
	b.leases = []any{map[string]any{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": time.Now().Unix() - 5, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	ask("name=printer-07&type=dhcp", "02:00:00:00:00:07 has 192.0.2.50 until ", "domain-name-servers: 192.0.2.10, from the subnet.")
	// A cached ACK can leave the original expiry in place. The explanation
	// must keep that observation separate from the configured timers.
	start := time.Now().Unix() - 7
	b.mu.Lock()
	b.leases = []any{map[string]any{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": start, "valid-lft": 30, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	ask("name=printer-07&type=dhcp", "until "+time.Unix(start+30, 0).UTC().Format(time.RFC3339), "An early renewal can keep the same expiry.")
	ask("name=192.0.2.120&type=DHCP", "No device has 192.0.2.120 now", "belongs to the pool")
	b.do("client", "explain?name=nobody&type=DHCP", nil, 404, nil)
	b.do("client", "explain?name=printer-07&type=DHCP&from=192.0.2.9", nil, 400, nil)
	b.do("client", "explain?name=&type=DHCP", nil, 400, nil)
	b.refuseKea("config-get")
	contains(t, b.do("client", "explain?name=02:00:00:00:00:07", nil, 503, nil), "The DHCP server cannot be read. Kea refused config-get")
}
