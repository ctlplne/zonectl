// SPDX-License-Identifier: BUSL-1.1

//go:build lab

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

// Run inside the verified DDNS service only. Check a new binary against the
// still-live resolver cache without restarting either serving engine.
func TestLeaseCache(t *testing.T) {
	if os.Getenv("ZONECTL_ISOLATED") != "yes" {
		t.Fatal("run via ./lab/ddns-cache")
	}
	ip, err := netip.ParseAddr(os.Getenv("STATION_IP"))
	if err != nil || !netip.MustParsePrefix("192.0.2.0/24").Contains(ip) || ip.As4()[3] < 100 || ip.As4()[3] > 149 {
		t.Fatal("unexpected station address")
	}
	raw, err := os.ReadFile("/run/zc/config")
	var site Server
	if err != nil || json.Unmarshal(raw, &site) != nil || site.Provider.Validate() != nil ||
		site.Provider.API != "127.0.0.1:8082" || site.Provider.Socket != "/run/zc/readonly.sock" || site.Provider.Authority != "192.0.2.10:5300" || site.Provider.Resolver != "192.0.2.10:53" || site.Execution.Exclusive {
		t.Fatal("require read-only DDNS lab")
	}
	token := rand.Text() + rand.Text()
	site.Users = []User{{"cache-check", "operator", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}}
	body := "address,name,device,owner\n" + ip.String() + ",station-77.lab.test,02:00:00:00:00:77,Facilities\n"
	req := httptest.NewRequest("POST", "http://"+endpoint+"/v1/preview", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	site.ServeHTTP(w, req)
	var out Report
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Snapshot.Network.DDNS || !out.Snapshot.Complete(time.Now()) {
		t.Fatal("incomplete DDNS preview")
	}
	for _, l := range out.Snapshot.Network.Leases {
		if l.Address == ip.String() && (l.End > time.Now().Unix() || l.State != 2) {
			t.Fatal("lease not reclaimed")
		}
	}
	for _, typ := range []string{"A", "PTR"} {
		negatives, positive, advice := 0, 0, 0
		for _, a := range out.Snapshot.Answers {
			if a.Type != typ || !a.Source.Fresh(time.Now()) {
				continue
			}
			if a.Source.System == "authority" && a.Status == "NXDOMAIN" {
				negatives++
			}
			expected := ip.String()
			if typ == "PTR" {
				expected = "station-77.lab.test."
			}
			if a.Source.System == "resolver" && a.Status == "NOERROR" && len(a.Values) == 1 && a.Values[0] == expected && a.TTL > 0 {
				positive++
			}
		}
		for _, f := range out.Findings {
			if f.Address == ip.String() && strings.HasPrefix(f.Problem, typ+" differs from the authority.") && strings.Contains(f.Action, "Repeat both lookups after") {
				t.Log(f.Problem, f.Action)
				advice++
			}
		}
		if negatives != 1 || positive != 1 || advice != 1 {
			t.Fatalf("%s authority negatives %d, resolver positives %d, deadlines %d", typ, negatives, positive, advice)
		}
	}
}
