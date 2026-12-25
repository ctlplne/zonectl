// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
)

func TestMetricsHoldCountsOnly(t *testing.T) {
	saved := time.Unix(1700000000, 0)
	s := siteSummary{siteEntry: siteEntry{Tenant: `te"am`, Site: "east\nx", View: "internal"}, Saved: &saved, complete: true, Devices: 3, Held: 2, Findings: 4, pool: 50, leased: 7, Frozen: "Secret project freeze",
		Changes: map[string]int{"verified": 2}, Attention: []ddi.Attention{{Role: "operator", Name: "printer.lab.test.", Address: "192.0.2.50", Owner: "Facilities"}}}
	got := map[string]float64{}
	for _, x := range s.samples() {
		got[x.name+"|"+x.labels] = x.value
		for _, private := range []string{"printer", "192.0.2", "Facilities", "Secret", "\n"} {
			if strings.Contains(x.labels, private) {
				t.Fatal("private value in a label", x)
			}
		}
	}
	site := `tenant="te\"am",site="east\nx",view="internal"`
	for k, v := range map[string]float64{"zonectl_frozen|" + site: 1, "zonectl_pool_leases|" + site: 7, "zonectl_changes|" + site + `,state="verified"`: 2, "zonectl_waiting|" + site + `,role="operator"`: 1, "zonectl_waiting|" + site + `,role="approver"`: 0, "zonectl_saved_timestamp_seconds|" + site: 1700000000} {
		if x, ok := got[k]; !ok || x != v {
			t.Fatal(k, x, ok)
		}
	}
	s.Problem = "down"
	if x := s.samples(); len(x) != 1 || x[0].value != 0 {
		t.Fatal("an unreadable site still reports counts", x)
	}
}

func TestMonitorTokenAndRequestLog(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(old)
	const watch = "synthetic-monitor-token-00000000000000000"
	e, err := newEstate([]*Server{testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, User{"ops", "operator", digest(sharedToken)}, User{"prometheus", monitorRole, digest(watch)})})
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, path string) int {
		r := httptest.NewRequest("GET", "http://"+endpoint+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w.Code
	}
	for _, path := range []string{"sites", "overview", "find?q=x", "identity", "inventory", "history", "export", "changes", "windows"} {
		if code := call(watch, "/v1/"+path); code != 403 {
			t.Fatal("monitor token reached", path, code)
		}
	}
	if code := call(sharedToken, "/v1/identity?q=private-term"); code != 200 {
		t.Fatal(code)
	}
	call("synthetic-wrong-token-0000000000000000000", "/v1/private-path-name/192.0.2.50")
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var last, before map[string]any
	if json.Unmarshal([]byte(lines[len(lines)-1]), &last) != nil || json.Unmarshal([]byte(lines[len(lines)-2]), &before) != nil {
		t.Fatal("log is not JSON", out.String())
	}
	if last["path"] != "unknown" || last["status"] != 401.0 || before["path"] != "/v1/identity" || before["user"] != "ops" || before["site"] != "east" {
		t.Fatal(last, before)
	}
	for _, private := range []string{"private-", "synthetic-", "192.0.2.50"} {
		if strings.Contains(out.String(), private) {
			t.Fatal("private value in the log", private)
		}
	}
}

func TestWebhookConfiguration(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte(strings.Repeat("s", 32)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	good := Webhook{Name: "tickets-01", URL: "https://hooks.example/z", SecretFile: secret}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	if k, err := good.secret(); err != nil || len(k) != 32 {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Webhook){
		"plain http": func(h *Webhook) { h.URL = "http://hooks.example" },
		"password":   func(h *Webhook) { h.URL = "https://u:p@hooks.example" },
		"short name": func(h *Webhook) { h.Name = "x" },
		"relative":   func(h *Webhook) { h.SecretFile = "secret" },
	} {
		h := good
		edit(&h)
		if h.validate() == nil {
			t.Fatal("accepted", name)
		}
	}
	// Published construction: HMAC-SHA256 over "time.body".
	if got := signNotice([]byte("key"), []byte("{}"), 1700000000); got != "t=1700000000,v1="+strings.TrimPrefix(got, "t=1700000000,v1=") || len(got) != len("t=1700000000,v1=")+64 {
		t.Fatal(got)
	}
	if signNotice([]byte("key"), []byte("{}"), 1700000001) == signNotice([]byte("key"), []byte("{}"), 1700000000) {
		t.Fatal("signature ignores the time")
	}
}

func TestReportTime(t *testing.T) {
	at := func(s string) time.Time { x, _ := time.Parse("2006-01-02 15:04", s); return x }
	w := Watch{EveryMinutes: 15, ReportAt: "06:30"}
	for _, x := range []struct {
		last, now string
		due       bool
	}{{"2026-01-01 06:30", "2026-01-02 06:29", false}, {"2026-01-01 06:30", "2026-01-02 06:30", true}, {"2026-01-02 06:31", "2026-01-02 23:00", false}, {"2026-01-01 06:00", "2026-01-02 01:00", true}} {
		if got := w.reportDue(at(x.last), at(x.now)); got != x.due {
			t.Error(x, got)
		}
	}
	if (Watch{EveryMinutes: 15}).reportDue(time.Time{}, time.Now()) {
		t.Error("a report without a time")
	}
	for _, bad := range []Watch{{}, {EveryMinutes: 4}, {EveryMinutes: 2000}, {EveryMinutes: 15, ReportAt: "25:00"}, {EveryMinutes: 15, ReportAt: "6"}} {
		if bad.validate() == nil {
			t.Error("accepted", bad)
		}
	}
}
