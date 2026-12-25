// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
	"zonectl/internal/store"
)

func TestSiteWatchAlertsOnce(t *testing.T) {
	watchRetry = 10 * time.Millisecond
	b := newBench(t)
	b.Watch = &Watch{EveryMinutes: 5, ReportAt: "00:00"}
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	ctx := context.Background()
	alerts := func() (out []ddi.SiteAlert) {
		t.Helper()
		if err := b.DB.Do(ctx, false, func(x *store.Tx) (e error) { out, e = x.SiteAlerts(); return e }); err != nil {
			t.Fatal(err)
		}
		return
	}
	stored := func(kind string) (n int) {
		var all []store.Event
		b.do("netops", "history", nil, 200, &all)
		for _, e := range all {
			if e.Kind == kind {
				n++
			}
		}
		return
	}
	look := func(want ...string) {
		t.Helper()
		if err := b.lookAround(ctx); err != nil {
			t.Fatal(err)
		}
		var open []string
		for _, a := range alerts() {
			if a.State == "open" {
				open = append(open, a.Kind+" "+a.Level)
			}
		}
		if strings.Join(open, ",") != strings.Join(want, ",") {
			t.Fatalf("open alerts %q, want %q", open, want)
		}
	}
	// The plan says .45 and the zone says .46, so that device starts as a problem.
	look("plan notice")
	look("plan notice")
	if n := stored("alert"); n != 1 {
		t.Fatal("one problem was stored", n, "times")
	}
	before := b.keaSets
	b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, []standin.Set{{Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.77"}}})
	look("device warning", "plan notice")
	// Without the DHCP server nothing is known about devices, so nothing is fixed.
	b.mu.Lock()
	kea := b.kea
	b.kea = map[string]any{}
	b.mu.Unlock()
	look("source urgent", "device warning", "plan notice")
	b.mu.Lock()
	b.kea = kea
	b.mu.Unlock()
	b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, []standin.Set{{Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.50"}}})
	look("plan notice")
	if b.keaSets != before {
		t.Fatal("the watch wrote to Kea")
	}
	if n := stored("refresh"); n != 1 {
		t.Fatal("the watch replaced the saved observations")
	}

	// A receiver gets levels and counts, and nothing that names a device.
	var raw []string
	var got []notice
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n notice
		var body json.RawMessage
		json.NewDecoder(r.Body).Decode(&body)
		json.Unmarshal(body, &n)
		raw, got = append(raw, string(body)), append(got, n)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte(strings.Repeat("s", 32)), 0600)
	h := Webhook{Name: "tickets-01", URL: srv.URL, SecretFile: file}
	from := b.histories()[0]
	b.notify(ctx, h, http.DefaultClient, from)
	b.watched = newWatched()
	checked := time.Time{}
	b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, nil)
	for range 2 {
		if err := b.watchDue(ctx, &checked, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.notify(ctx, h, http.DefaultClient, from); err != nil || len(got) != 2 {
		t.Fatal(err, raw)
	}
	if got[0].Kind != "alert" || got[0].ID != "device/printer-07-001" || got[0].Level != "warning" || got[0].State != "open" {
		t.Fatal(raw[0])
	}
	if got[1].Kind != "report" || got[1].Counts["alerts-warning"] != 1 || got[1].Counts["alerts-notice"] != 1 || got[1].Counts["waiting-observer"] != 1 {
		t.Fatal(raw[1])
	}
	for _, no := range []string{"192.0.2", "lab.test", "02:00", "Facilities", "plotter"} {
		if strings.Contains(strings.Join(raw, ""), no) {
			t.Error("a notice contains", no)
		}
	}
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/metrics", nil)
	r.Header.Set("Authorization", "Bearer "+b.tokens["netops"])
	page := httptest.NewRecorder()
	e.ServeHTTP(page, r)
	if !strings.Contains(page.Body.String(), `zonectl_alerts{tenant="demo",site="bench",view="internal",level="warning"} 1`) || !strings.Contains(page.Body.String(), "zonectl_watch_timestamp_seconds{") {
		t.Fatal(page.Body.String())
	}
}
