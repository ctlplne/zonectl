// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func (b *bench) askRecords(who, id, sheet string) recordRequest {
	b.t.Helper()
	action := "propose"
	if id == "" {
		action = "preview"
	}
	return b.records(who, obj{"Action": action, "ID": id, "Of": "", "Rows": sheet, "Revision": "", "Reason": "test", "Until": ""})
}

func (b *bench) records(who string, body obj) recordRequest {
	b.t.Helper()
	var out recordRequest
	b.do(who, "records", body, 200, &out)
	return out
}

func step(action string, c recordRequest) obj {
	return obj{"Action": action, "ID": c.ID, "Of": "", "Rows": "", "Revision": c.Revision, "Reason": "test", "Until": ""}
}

func (b *bench) zone(who, query string) recordReport {
	b.t.Helper()
	var out recordReport
	b.do(who, "records"+query, nil, 200, &out)
	return out
}

func (b *bench) set(name, typ string) string {
	sets, _ := b.zones.List("lab.test.")
	for _, s := range sets {
		if s.Name == name && s.Type == typ {
			return strings.Join(s.Values, " ")
		}
	}
	return ""
}

func (b *bench) recordList(who string) recordList {
	b.t.Helper()
	var out recordList
	b.do(who, "recordchanges", nil, 200, &out)
	return out
}

const webSheet = `name,type,ttl,value
www,CNAME,300,plotter.lab.test
@,MX,300,10 plotter.lab.test
@,TXT,300,v=spf1 mx -all
Bücher,A,300,192.0.2.70
`

func TestRecordChangeLifecycle(t *testing.T) {
	b := newBench(t)
	b.zones.Zones["lab.test."] = append(b.zones.Zones["lab.test."], standin.Set{Name: "lab.test.", Type: "NS", TTL: 900, Values: []string{"ns1.example."}})
	r := b.zone("client", "")
	if l := b.recordList("client"); !l.Writes || len(l.Requests) != 0 || l.Next != "Nothing is waiting for you." {
		t.Fatalf("%+v", l)
	}
	if r.Total != 8 || r.Sets[0].Name == "" || r.Sets[6].Keeper != "the DNS server" || len(r.Problems) != 0 {
		t.Fatalf("%+v", r)
	}
	for _, path := range []string{"records", "recordchanges"} {
		if raw := b.do("client", path, nil, 200, nil); strings.Contains(raw, "null") {
			t.Fatal(raw)
		}
	}
	// A preview stores nothing. The person sees the stored form of a name.
	p := b.askRecords("developer", "", webSheet)
	if p.State != "preview" || len(p.Sets) != 4 || !strings.Contains(strings.Join(p.Notes, "\n"), "bücher.lab.test. is stored as xn--bcher-kva.lab.test.") || len(b.recordList("netops").Requests) != 0 {
		t.Fatalf("%+v", p)
	}
	c := b.askRecords("developer", "rec-web-01", webSheet)
	if again := b.askRecords("developer", "rec-web-01", webSheet); again.Revision != c.Revision || c.State != "proposed" || !slices.Equal(c.May, []string{"cancel"}) {
		t.Fatalf("%+v", again)
	}
	contains(t, b.do("developer", "records", obj{"Action": "propose", "ID": "rec-web-01", "Of": "", "Rows": "name,type,value\nx,A,192.0.2.9", "Revision": "", "Reason": "test", "Until": ""}, 409, nil), "used for another record change")
	b.do("developer", "records", step("approve", c), 403, nil)
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "is proposed, so it cannot be published")
	bad := c
	bad.Revision = strings.Repeat("0", 64)
	contains(t, b.do("reviewer", "records", step("approve", bad), 409, nil), "exact revision")
	if c = b.records("reviewer", step("approve", c)); c.State != "approved" || c.Approver != "reviewer" {
		t.Fatalf("%+v", c)
	}
	b.do("developer", "records", step("apply", c), 403, nil)
	if c = b.records("netops", step("apply", c)); c.State != "verified" || len(c.Answers) != 8 || b.cloud.Writes != 1 {
		t.Fatalf("%+v %d", c, b.cloud.Writes)
	}
	if b.set("www.lab.test.", "CNAME") != "plotter.lab.test." || b.set("xn--bcher-kva.lab.test.", "A") != "192.0.2.70" || b.set("lab.test.", "TXT") != `"v=spf1 mx -all"` {
		t.Fatal(b.zones.Zones["lab.test."])
	}
	// Publishing it again writes nothing.
	if c = b.records("netops", step("apply", c)); c.State != "verified" || b.cloud.Writes != 1 {
		t.Fatal(c.State, b.cloud.Writes)
	}
	if r = b.zone("netops", "?q=b%C3%BCcher"); r.Matches != 1 || r.Sets[0].Shown != "bücher.lab.test." || r.Sets[0].Keeper != "" {
		t.Fatalf("%+v", r.Sets)
	}
	// Taking it back needs another approval and restores the zone.
	back := b.records("developer", obj{"Action": "undo", "ID": "rec-web-02", "Of": "rec-web-01", "Rows": "", "Revision": "", "Reason": "Wrong server", "Until": ""})
	if back.Undoes != "rec-web-01" || len(back.Sets) != 4 || back.Sets[0].After != nil {
		t.Fatalf("%+v", back)
	}
	b.records("reviewer", step("approve", back))
	if back = b.records("netops", step("apply", back)); back.State != "verified" || b.set("www.lab.test.", "CNAME") != "" || b.set("plotter.lab.test.", "A") != "192.0.2.46" {
		t.Fatalf("%+v", back)
	}
	contains(t, b.do("developer", "records", obj{"Action": "undo", "ID": "rec-web-03", "Of": "rec-web-01", "Rows": "", "Revision": "", "Reason": "again", "Until": ""}, 409, nil), "Someone changed one of these record sets after rec-web-01")
	if raw := b.do("netops", "history", nil, 200, nil); strings.Count(raw, `"record-verified"`) != 2 || strings.Count(raw, `"record-dispatch"`) != 2 {
		t.Error("the history is incomplete")
	}
}

func TestRecordChangeStopsOnConflicts(t *testing.T) {
	b := newBench(t)
	device := b.approved("printer-07-001", "07")
	contains(t, b.do("developer", "records", obj{"Action": "preview", "ID": "", "Of": "", "Rows": "name,type,value\nprinter-07,TXT,x", "Revision": "", "Reason": "", "Until": ""}, 409, nil), "belongs to the device change printer-07-001")
	_ = device
	c := b.askRecords("developer", "rec-0000001", "action,name,type,value\nadd,plotter,A,192.0.2.47")
	contains(t, b.askRecords("developer", "", "name,type,value\nplotter,A,192.0.2.48").Views[0], "The open request rec-0000001 changes one of the same sets")
	// The set changes between the request and its approval.
	edit := func(values ...string) {
		b.zones.Apply("lab.test.", []standin.Set{{Name: "plotter.lab.test.", Type: "A"}}, []standin.Set{{Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: values}})
	}
	edit("192.0.2.99")
	contains(t, b.do("reviewer", "records", step("approve", c), 409, nil), "The zone changed after this request was made")
	edit("192.0.2.46")
	b.records("reviewer", step("approve", c))
	// It changes again between the approval and the write.
	edit("192.0.2.99")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "Someone else changed plotter.lab.test. A meanwhile")
	edit("192.0.2.46")
	// A freeze stops it before the first write.
	b.do("netops", "freeze", obj{"ID": "freeze-01", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Holiday"}, 200, nil)
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "frozen until")
	b.do("reviewer", "unfreeze", obj{"ID": "freeze-01", "Reason": "done"}, 200, nil)
	// The provider's own condition catches an edit at the very moment.
	b.cloud.Set(func(s *standin.Server) {
		s.Before = func(string) error { s.Before = nil; edit("192.0.2.98"); return nil }
	})
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "Nothing was overwritten")
	if b.set("plotter.lab.test.", "A") != "192.0.2.98" {
		t.Fatal("overwrote a rival edit")
	}
	edit("192.0.2.46")
	// The answer gets lost. Repeating the step finds the write and adds nothing.
	b.cloud.Set(func(s *standin.Server) { s.After = func(string) bool { s.After = nil; return true } })
	before := b.cloud.Writes
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "gave no clear answer")
	if x := b.recordList("netops").Requests[0]; x.State != "publishing" || !slices.Equal(x.May, []string{"apply"}) || x.Sent == nil {
		t.Fatalf("%+v", x)
	}
	if c = b.records("netops", step("apply", c)); c.State != "verified" || b.cloud.Writes != before+1 {
		t.Fatal(c.State, b.cloud.Writes, before)
	}
	// A server that does not answer leaves it unverified.
	b.dnsDown.Store(true)
	x := b.askRecords("developer", "rec-0000002", "name,type,value\nnew,A,192.0.2.71")
	b.records("reviewer", step("approve", x))
	if x = b.records("netops", step("apply", x)); x.State != "published" || !strings.Contains(x.Next, "Not every server gives the approved answer yet") || x.CacheUntil == nil {
		t.Fatalf("%+v", x)
	}
	b.dnsDown.Store(false)
	if x = b.records("client", step("check", x)); x.State != "verified" {
		t.Fatalf("%+v", x)
	}
	// Someone cancels, and nothing was sent.
	y := b.askRecords("developer", "rec-0000003", "name,type,value\nother,A,192.0.2.72")
	b.do("netops", "records", step("cancel", y), 409, nil)
	if y = b.records("reviewer", step("cancel", y)); y.State != "cancelled" || b.set("other.lab.test.", "A") != "" {
		t.Fatalf("%+v", y)
	}
	// A device cannot take a name that a record change made.
	b.do("developer", "request", obj{"ID": "printer-08-001", "Request": obj{"Name": "new.lab.test", "Device": "02:00:00:00:00:08", "Owner": "F", "Reason": "r", "RetireOn": "2099-01-01"}}, 409, nil)
}

func TestRecordChangeInBothZonesContinues(t *testing.T) {
	b := newBench(t)
	c := b.askRecords("netops", "rec-both-01", "name,type,ttl,value\ncamera,A,60,192.0.2.90\n192.0.2.90,PTR,60,camera.lab.test")
	b.records("reviewer", step("approve", c))
	b.cloud.Set(func(s *standin.Server) {
		s.Before = func(typ string) error {
			if typ == "PTR" {
				return errors.New("down")
			}
			return nil
		}
	})
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "gave no clear answer")
	if b.set("camera.lab.test.", "A") != "192.0.2.90" {
		t.Fatal("the first zone was not written")
	}
	contains(t, b.do("developer", "records", obj{"Action": "undo", "ID": "rec-both-02", "Of": "rec-both-01", "Rows": "", "Revision": "", "Reason": "x", "Until": ""}, 409, nil), "Only a published record change")
	b.cloud.Set(func(s *standin.Server) { s.Before = nil })
	if c = b.records("netops", step("apply", c)); c.State != "verified" || b.cloud.Writes != 2 {
		t.Fatal(c.State, b.cloud.Writes)
	}
}

// A change that cannot go on ends with a clear account of what stays.
func TestRecordChangeLeftUnfinished(t *testing.T) {
	b := newBench(t)
	c := b.askRecords("developer", "rec-left-01", "name,type,ttl,value\ncamera,A,60,192.0.2.90\n192.0.2.90,PTR,60,camera.lab.test")
	b.records("reviewer", step("approve", c))
	down := func(only string) {
		b.cloud.Set(func(s *standin.Server) {
			s.Before = func(typ string) error {
				if only == "" || typ == only {
					return errors.New("down")
				}
				return nil
			}
		})
	}
	down("PTR")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "gave no clear answer")
	contains(t, b.do("reviewer", "records", step("cancel", c), 409, nil), "can still arrive")
	lateWrite = 0
	defer func() { lateWrite = 2 * time.Minute }()
	b.do("netops", "records", step("cancel", c), 409, nil)
	c = b.records("reviewer", step("cancel", c))
	if c.State != "cancelled" || !slices.Equal(c.Stays, []string{"camera.lab.test. A"}) || !strings.Contains(c.Next, "are published and stay: camera.lab.test. A") {
		t.Fatalf("%+v", c)
	}
	// Nothing arrived, and someone else edits the set meanwhile.
	c = b.askRecords("developer", "rec-left-02", "name,type,value\nplotter,A,192.0.2.48")
	b.records("reviewer", step("approve", c))
	down("")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "gave no clear answer")
	b.zones.Apply("lab.test.", []standin.Set{{Name: "plotter.lab.test.", Type: "A"}}, []standin.Set{{Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.99"}}})
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "Someone else changed")
	if c = b.records("developer", step("cancel", c)); c.State != "cancelled" || len(c.Stays) != 0 || c.Next != "Nothing was changed by it." {
		t.Fatalf("%+v", c)
	}
}

// A temporary change ends by itself, as it was approved.
func TestRecordChangeEndsByItself(t *testing.T) {
	b := newBench(t)
	ask := func(id, sheet, until string, code int) recordRequest {
		t.Helper()
		var out recordRequest
		var into any
		if code == 200 {
			into = &out
		}
		b.do("developer", "records", obj{"Action": "propose", "ID": id, "Of": "", "Rows": sheet, "Revision": "", "Reason": "test", "Until": until}, code, into)
		return out
	}
	publish := func(c recordRequest) recordRequest {
		t.Helper()
		return b.records("netops", step("apply", b.records("reviewer", step("approve", c))))
	}
	const guest = "name,type,ttl,value\nguest,A,60,192.0.2.70\nplotter,A,20,192.0.2.47"
	for _, bad := range []string{stamp(-time.Minute), "tomorrow", stamp(3 * 365 * 24 * time.Hour)} {
		ask("rec-end-00", guest, bad, 400)
	}
	c := ask("rec-end-01", guest, stamp(time.Hour), 200)
	if c.Until == nil || !strings.Contains(c.Next, "and about the end") {
		t.Fatalf("%+v", c)
	}
	if c = publish(c); c.State != "verified" || !strings.Contains(c.Next, "zonectl takes it back at") {
		t.Fatalf("%+v", c)
	}
	due := func(after time.Duration) {
		t.Helper()
		if err := b.recordsDue(t.Context(), time.Now().Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	due(59 * time.Minute)
	if b.set("guest.lab.test.", "A") != "192.0.2.70" {
		t.Fatal("ended too early")
	}
	// The same sheet with a later end keeps the records longer.
	ask("rec-end-02", guest, "", 409)
	longer := ask("rec-end-02", guest, stamp(3*time.Hour), 200)
	if longer.Prolongs != "rec-end-01" || !strings.Contains(longer.Notes[0], "The end moves from") {
		t.Fatalf("%+v", longer)
	}
	writes := b.cloud.Writes
	if longer = publish(longer); longer.State != "verified" || b.cloud.Writes != writes {
		t.Fatalf("%+v", longer)
	}
	due(2 * time.Hour)
	if b.set("guest.lab.test.", "A") != "192.0.2.70" {
		t.Fatal("the first end still counts")
	}
	// Only one of two approved requests can move the same end.
	one := b.records("reviewer", step("approve", ask("rec-end-2a", guest, stamp(5*time.Hour), 200)))
	two := b.records("reviewer", step("approve", ask("rec-end-2b", guest, stamp(4*time.Hour), 200)))
	if one.Prolongs != "rec-end-02" || two.Prolongs != "rec-end-02" {
		t.Fatal(one.Prolongs, two.Prolongs)
	}
	b.records("netops", step("apply", two))
	contains(t, b.do("netops", "records", step("apply", one), 409, nil), "got another end meanwhile")
	b.records("developer", step("cancel", one))
	// Someone else edits one of the sets. The end stops and asks for help.
	b.zones.Apply("lab.test.", []standin.Set{{Name: "plotter.lab.test.", Type: "A"}}, []standin.Set{{Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.99"}}})
	due(5 * time.Hour)
	list := b.recordList("netops").Requests
	if list[0].ID != "rec-end-2b.end" || list[0].State != "approved" || list[0].Approver != "reviewer" || !slices.Equal(list[0].May, []string{"apply"}) || b.set("guest.lab.test.", "A") != "192.0.2.70" {
		t.Fatalf("%+v", list[0])
	}
	contains(t, b.do("netops", "records", step("apply", list[0]), 409, nil), "Someone else changed plotter.lab.test. A meanwhile")
	b.zones.Apply("lab.test.", []standin.Set{{Name: "plotter.lab.test.", Type: "A"}}, []standin.Set{{Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.47"}}})
	due(5 * time.Hour)
	due(6 * time.Hour)
	if b.set("guest.lab.test.", "A") != "" || b.set("plotter.lab.test.", "A") != "192.0.2.46" {
		t.Fatal(b.set("guest.lab.test.", "A"), b.set("plotter.lab.test.", "A"))
	}
	list = b.recordList("netops").Requests
	if len(list) != 5 || list[0].State != "verified" {
		t.Fatalf("%+v", list[0])
	}
	// A change that nobody published in time does nothing.
	var late recordRequest
	for i, wait := 0, 1200*time.Millisecond; ; i, wait = i+1, wait*3 {
		late = ask(fmt.Sprintf("rec-end-03%d", i), "name,type,value\nlate,A,192.0.2.71", time.Now().Add(wait).UTC().Format(time.RFC3339Nano), 200)
		if r := b.try("reviewer", "records", step("approve", late)); r.Code == 200 {
			break
		} else if wait > time.Minute {
			t.Fatal(r.Body)
		}
		b.records("developer", step("cancel", late)) // This machine was too busy.
	}
	time.Sleep(time.Until(*late.Until))
	contains(t, b.do("netops", "records", step("apply", late), 409, nil), "The end of this change has passed")
	// Only zonectl itself uses the mark of an end.
	ask("rec-end-04.end", guest, "", 400)
	// Someone takes a temporary change back early, so nothing is left to end.
	early := publish(ask("rec-end-05", "name,type,value\nearly,A,192.0.2.72", stamp(time.Hour), 200))
	back := b.records("developer", obj{"Action": "undo", "ID": "rec-end-06", "Of": early.ID, "Rows": "", "Revision": "", "Reason": "done", "Until": ""})
	publish(back)
	due(2 * time.Hour)
	if list = b.recordList("netops").Requests; slices.ContainsFunc(list, func(c recordRequest) bool { return c.ID == "rec-end-05.end" }) {
		t.Fatalf("%+v", list)
	}
}

func TestExplainThroughTheService(t *testing.T) {
	b := newBench(t)
	ask := func(query, want string) ddi.Explained {
		t.Helper()
		var out ddi.Explained
		b.do("client", "explain?"+query, nil, 200, &out)
		if !strings.Contains(out.Result, want) || len(out.Steps) == 0 {
			t.Fatalf("%s: %+v", query, out)
		}
		return out
	}
	ask("name=plotter", "Clients of this site get: 192.0.2.46.")
	ask("name=plotter.lab.test&type=mx&from=192.0.2.9", "The client 192.0.2.9 gets: no record of this type.")
	ask("name=absent.lab.test", "get: no such name.")
	if x := ask("name=192.0.2.46", "no such name"); x.Type != "PTR" || x.Name != "46.2.0.192.in-addr.arpa." {
		t.Fatalf("%+v", x)
	}
	for _, bad := range []string{"", "name=", "name=a&name=b", "name=plotter&type=ANY", "name=plotter&from=here", "name=plotter&x=1", "name=a%20b.lab.test"} {
		b.do("client", "explain?"+bad, nil, 400, nil)
	}
	b.dnsDown.Store(true)
	ask("name=plotter", "get no usable answer from the resolver")
}

// An approval holds only while the change means the same for other records.
func TestRecordChangeMeansSomethingElse(t *testing.T) {
	b := newBench(t)
	c := b.askRecords("developer", "rec-mean-01", "name,type,value\nwww,CNAME,plotter.lab.test")
	b.records("reviewer", step("approve", c))
	b.zones.Apply("lab.test.", []standin.Set{{Name: "plotter.lab.test.", Type: "A"}}, nil)
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "means something else now")
	if b.set("www.lab.test.", "CNAME") != "" {
		t.Fatal("published a change with another meaning")
	}
}

func TestRecordChangesShowInOverview(t *testing.T) {
	b, annex := planned(t)
	c := b.askRecords("developer", "rec-over-01", "name,type,value\nweb,A,192.0.2.80")
	look := func() []ddi.Attention {
		t.Helper()
		w := b.estate.sites[0]
		return w.summary(t.Context(), entry(w, User{ID: "reviewer", Role: "approver"}), time.Now(), nil).Attention
	}
	if a := look(); len(a) != 1 || a[0].State != ddi.RecordState || a[0].Role != "approver" || a[0].Name != "web.lab.test." {
		t.Fatalf("%+v", a)
	}
	c = b.records("reviewer", step("approve", c))
	if a := look(); len(a) != 1 || a[0].Role != "operator" {
		t.Fatalf("%+v", a)
	}
	b.records("netops", step("apply", c))
	if a := look(); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
	// Another view of the same zone keeps its own record, and the person learns it.
	annex.Provider.Scope.View = "guest"
	annex.Execution.Scope.View, annex.DB.Scope.View = "guest", "guest"
	b.on(annex).do("netops", "refresh", "address,name,device,owner\n198.18.96.60,door.lab.test,02:00:00:00:00:60,Facilities\n", 200, nil)
	users := annex.Users
	annex.Users = b.Users
	if v := b.askRecords("developer", "", "name,type,value\nplotter,A,192.0.2.48").Views; len(v) != 1 || !strings.Contains(v[0], "The view guest at site annex has its own answer for plotter.lab.test. It stays") || strings.Contains(v[0], "192.0.2") {
		t.Fatal(v)
	}
	// Someone who may not read the other site does not learn of it.
	annex.Users = users
	if v := b.askRecords("developer", "", "name,type,value\nplotter,A,192.0.2.48").Views; len(v) != 0 {
		t.Fatal(v)
	}
	b.Execution.Exclusive = false
	contains(t, b.do("developer", "records", obj{"Action": "preview", "ID": "", "Of": "", "Rows": "name,type,value\nx,A,192.0.2.9", "Revision": "", "Reason": "", "Until": ""}, 409, nil), "zonectl only reads the zones of this site")
	if r := b.recordList("developer"); r.Writes || !strings.Contains(r.Next, "only reads") {
		t.Fatalf("%+v", r)
	}
}

func TestRecordCommands(t *testing.T) {
	for args, want := range map[string]string{
		"record check -":                              `{"Action":"preview","ID":"","Of":"","Reason":"","Revision":"","Rows":"sheet","Until":""}`,
		"record ask rec-0001 New -":                   `{"Action":"propose","ID":"rec-0001","Of":"","Reason":"New","Revision":"","Rows":"sheet","Until":""}`,
		"record publish rec-0001 abc":                 `{"Action":"apply","ID":"rec-0001","Of":"","Reason":"","Revision":"abc","Rows":"","Until":""}`,
		"record verify rec-0001 abc":                  `{"Action":"check","ID":"rec-0001","Of":"","Reason":"","Revision":"abc","Rows":"","Until":""}`,
		"record undo rec-0002 x rec-001":              `{"Action":"undo","ID":"rec-0002","Of":"rec-001","Reason":"x","Revision":"","Rows":"","Until":""}`,
		"record ask rec-0001 New - 2027-01-31T18:00Z": `{"Action":"propose","ID":"rec-0001","Of":"","Reason":"New","Revision":"","Rows":"sheet","Until":"2027-01-31T18:00Z"}`,
		"record": "", "record undo rec-0002": "", "record drop x": "",
	} {
		raw, err := recordCall(strings.Fields(args), strings.NewReader("sheet"))
		if string(raw) != want || (err == nil) != (want != "") || err == nil && !json.Valid(raw) {
			t.Error(args, string(raw), err)
		}
	}
}
