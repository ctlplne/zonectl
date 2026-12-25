// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func TestValidationValuesKeepNeighbours(t *testing.T) {
	ctx := context.Background()
	name := "_acme-challenge.web.lab.test."
	one, two := strings.Repeat("a", 43), strings.Repeat("b", 43)
	foreign := `"someone-elses-value"`
	check := func(t *testing.T, site, w Config) {
		read := func() []string {
			t.Helper()
			zone, err := site.ReadZone(ctx, "lab.test.")
			if err != nil {
				t.Fatal(err)
			}
			v := find(zone, name, "TXT").Values
			slices.Sort(v)
			return v
		}
		for _, v := range []string{one, two, two} { // the last one repeats
			if err := w.ChangeTXT(ctx, name, v, true); err != nil {
				t.Fatal(err)
			}
		}
		if got := read(); !slices.Equal(got, []string{`"` + one + `"`, `"` + two + `"`, foreign}) {
			t.Fatal("three values expected", got)
		}
		for range 2 {
			if err := w.ChangeTXT(ctx, name, one, false); err != nil {
				t.Fatal(err)
			}
		}
		if got := read(); !slices.Equal(got, []string{`"` + two + `"`, foreign}) {
			t.Fatal("removal touched another value", got)
		}
		for _, x := range [][2]string{{"_acme-challenge.web.example.", one}, {name, "short"}, {name, strings.Repeat("a", 42) + `"`}} {
			if err := w.ChangeTXT(ctx, x[0], x[1], true); err == nil {
				t.Fatal("wrote", x)
			}
		}
		if err := site.ChangeTXT(ctx, name, two, false); err == nil && site.Cloud != nil {
			t.Fatal("an observing site wrote")
		}
	}
	for _, p := range []string{"route53", "google"} {
		t.Run(p, func(t *testing.T) {
			x := newCloud(t, p, false)
			x.store.Zones["lab.test."] = append(x.store.Zones["lab.test."], standin.Set{Name: name, Type: "TXT", TTL: 60, Values: []string{foreign}})
			w, err := x.site.Writer(x.grant)
			if err != nil {
				t.Fatal(err)
			}
			check(t, x.site, w)
		})
	}
	t.Run("azure is refused", func(t *testing.T) {
		x := newCloud(t, "azure", false)
		w, _ := x.site.Writer(x.grant)
		if err := w.ChangeTXT(ctx, name, one, true); err == nil || x.srv.Writes != 0 {
			t.Fatal("wrote an unsupported type", err)
		}
	})
	t.Run("powerdns", func(t *testing.T) {
		type rrset struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			TTL     uint32 `json:"ttl"`
			Change  string `json:"changetype,omitempty"`
			Records []struct {
				Content  string `json:"content"`
				Disabled bool   `json:"disabled"`
			} `json:"records"`
		}
		var mu sync.Mutex
		zone := map[string]rrset{}
		put := func(name, typ string, ttl uint32, values ...string) {
			r := rrset{Name: name, Type: typ, TTL: ttl}
			for _, v := range values {
				r.Records = append(r.Records, struct {
					Content  string `json:"content"`
					Disabled bool   `json:"disabled"`
				}{v, false})
			}
			zone[name+typ] = r
		}
		put("lab.test.", "SOA", 60, "ns. host. 1 2 3 4 5")
		put(name, "TXT", 60, foreign)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == "PATCH" {
				var in struct{ RRSets []rrset }
				json.NewDecoder(r.Body).Decode(&in)
				for _, x := range in.RRSets {
					if x.Change == "DELETE" {
						delete(zone, x.Name+x.Type)
					} else {
						zone[x.Name+x.Type] = x
					}
				}
				w.WriteHeader(204)
				return
			}
			list := []rrset{}
			for _, x := range zone {
				list = append(list, x)
			}
			json.NewEncoder(w).Encode(map[string]any{"name": "lab.test.", "serial": 1, "rrsets": list})
		}))
		defer srv.Close()
		key := t.TempDir() + "/key"
		if err := os.WriteFile(key, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
		c := Config{API: strings.TrimPrefix(srv.URL, "http://"), KeyFile: key, Scope: ddi.Scope{Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}}
		check(t, c, c)
	})
}
