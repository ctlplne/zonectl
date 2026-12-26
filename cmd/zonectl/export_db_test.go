// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"zonectl/internal/store"
)

func TestExportRequiresMatchingHistory(t *testing.T) {
	b := newBench(t)
	var bundle Bundle
	b.do("netops", "export?history=no", nil, 200, &bundle)
	if bundle.Last < 2 {
		t.Fatal("missing export event")
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]json.RawMessage)
	}{
		{"missing history", func(p map[string]json.RawMessage) { delete(p, "History") }},
		{"missing sequence", func(p map[string]json.RawMessage) { delete(p, "Last") }},
		{"zero sequence", func(p map[string]json.RawMessage) { p["Last"] = json.RawMessage("0") }},
		{"unknown sequence", func(p map[string]json.RawMessage) {
			p["Last"] = json.RawMessage(strconv.FormatInt(bundle.Last+1, 10))
		}},
		{"different event", func(p map[string]json.RawMessage) {
			p["Last"] = json.RawMessage(strconv.FormatInt(bundle.Last-1, 10))
		}},
		{"different inventory", func(p map[string]json.RawMessage) { p["Inventory"] = json.RawMessage("{}") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parts, err := bundle.parts()
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(parts)
			w := httptest.NewRecorder()
			b.sendExport(w, httptest.NewRequest("GET", "/v1/export", nil), parts)
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("incomplete export returned HTTP %d", w.Code)
			}
		})
	}
}

// A history can take minutes on a slow line. Meanwhile the site has to work for
// everybody else, and one person must not load it many times.
func TestSlowDownloadsHoldUpNobody(t *testing.T) {
	b := newBench(t)
	text := make([]byte, 60<<10)
	for range 100 {
		rand.Read(text) // Kernels keep some megabytes for a reader that does not read.
		if err := b.DB.Do(t.Context(), true, func(tx *store.Tx) error {
			return tx.Append("netops", "readback", rand.Text(), obj{"ID": "older", "Sources": text})
		}); err != nil {
			t.Fatal(err)
		}
	}
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = endpoint
		e.ServeHTTP(w, r)
	}))
	defer web.Close()
	ask := func(who, path string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("GET", web.URL+"/v1/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+b.tokens[who])
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(who, path, err)
		}
		return resp
	}
	var slow []*http.Response
	for _, who := range []string{"netops", "developer", "reviewer", "client"} {
		resp := ask(who, "history")
		if resp.StatusCode != 200 {
			t.Fatal(who, resp.StatusCode)
		}
		slow = append(slow, resp) // and nobody reads it
	}
	start := time.Now()
	resp := ask("netops", "changes")
	if io.Copy(io.Discard, resp.Body); resp.StatusCode != 200 || time.Since(start) > siteWait/2 {
		t.Fatal("slow downloads hold up the site", resp.StatusCode, time.Since(start))
	}
	resp.Body.Close()
	resp = ask("netops", "history")
	said, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || !strings.Contains(string(said), "You are loading an export or a history of this site already") {
		t.Fatal("one person loads the history twice", resp.StatusCode, len(said))
	}
	// Whoever reads on gets all of it, and can start again.
	var list []store.Event
	if err := json.NewDecoder(slow[1].Body).Decode(&list); err != nil || len(list) < 100 {
		t.Fatal(len(list), err)
	}
	for i := 1; i < len(list); i++ {
		if list[i].Seq <= list[i-1].Seq {
			t.Fatal("events out of order or twice", i)
		}
	}
	for _, x := range slow {
		x.Body.Close()
	}
	waitFor(t, "end of the downloads", func() bool {
		resp := ask("netops", "history")
		defer resp.Body.Close()
		n, err := io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == 200 && n > 5<<20 && err == nil
	})
}
