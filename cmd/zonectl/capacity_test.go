// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
)

func TestWorksheetRoutes(t *testing.T) {
	token := strings.Repeat("t", 40)
	server := Server{Users: []User{{"plan", "requester", fmt.Sprintf("%x", sha256.Sum256([]byte(token)))}}}
	post := func(body string, want int) string {
		t.Helper()
		req := httptest.NewRequest("POST", "http://"+endpoint+"/v1/capacity", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("got %d want %d: %s", w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	const body = `{"Block":"2001:db8::/32","Bits":64,"Used":"2001:db8::/48","Excluded":"","Target":"","TargetUsed":""}`
	var result capacityReport
	if e := json.Unmarshal([]byte(post(body, 200)), &result); e != nil || result.Mode != "worksheet" || result.Blocked != "65536" || result.FirstGap != "2001:db8:1::/64" || result.Sources == nil || len(result.Sources) != 0 {
		t.Fatal(result, e)
	}
	post(body+"{}", 400)
	post(strings.Replace(body, `"Bits":64`, `"Bits":32,"Bits":64`, 1), 400)
	post(strings.Replace(body, `"Used"`, `"used"`, 1), 400)
	post(strings.Replace(body, "2001:db8::/32", "site", 1), 403)
	post(strings.Replace(body, "2001:db8::/32", "delegated", 1), 403)
	server.Users[0].Role = "operator"
	post(strings.Replace(body, "2001:db8::/32", "delegated", 1), 409)
}

func TestLiveCapacityRequiresCompleteScope(t *testing.T) {
	now := time.Unix(230, 0)
	scope := ddi.Scope{Tenant: "red", Site: "lab", Domain: "a", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	src := func(k string) ddi.Source {
		return ddi.Source{System: k, Location: "lab/internal", Observed: now, Expires: now.Add(time.Minute)}
	}
	p := ddi.Assignment{Address: "192.0.2.1", Name: "one.lab.test."}
	s := ddi.Snapshot{Scope: scope, Plan: []ddi.Assignment{p},
		Sources: []ddi.Source{src("PowerDNS " + scope.Zone), src("PowerDNS " + scope.Reverse), src("Kea subnet"), src("Kea leases")},
		Network: ddi.DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.100 - 192.0.2.149"}, Reservations: []ddi.Assignment{{Address: "192.0.2.2"}}, Leases: []ddi.Lease{{Address: "192.0.2.3", State: 1}}},
		Records: []ddi.Record{{Zone: scope.Reverse, Name: "4." + scope.Reverse, Type: "PTR"}, {Type: "A", Values: []string{"192.0.2.5", "198.51.100.7"}, Disabled: []string{"192.0.2.6"}}},
	}
	for _, role := range []string{"authority", "resolver"} {
		s.Answers = append(s.Answers, ddi.Answer{Status: "NOERROR", Source: src(role), Name: p.Name, Type: "A", Values: []string{"192.0.2.7"}}, ddi.Answer{Status: "NOERROR", Source: src(role), Name: "1." + scope.Reverse, Type: "PTR", Values: []string{p.Name}})
	}
	claims := []ddi.Assignment{{Address: "192.0.2.8"}}
	test := func() (ddi.Capacity, error) {
		q := ddi.SpaceRequest{Bits: 32}
		if e := addInventory(&q, s, claims, ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"}, now); e != nil {
			return ddi.Capacity{}, e
		}
		return ddi.PreviewSpace(q)
	}
	out, e := test()
	if e != nil || out.FirstGap != "192.0.2.9" || out.Blocked != "70" {
		t.Fatal(out, e)
	}
	old := s.Answers[0]
	s.Answers[0] = s.Answers[2]
	if _, e = test(); e == nil {
		t.Fatal("missing independent authority")
	}
	s.Answers[0] = ddi.Answer{Source: old.Source, Status: "NXDOMAIN", Name: old.Name, Type: old.Type}
	if _, e = test(); e == nil {
		t.Fatal("missing negative authority")
	}
	ttl := uint32(30)
	s.Answers[0].NegativeTTL = &ttl
	if ok, e := test(); e != nil || ok.Blocked != "70" {
		t.Fatal("lost resolver usage", ok, e)
	}
	s.Answers[0] = old
	s.Answers[1].Source.Problem = "unavailable"
	if _, e = test(); e == nil {
		t.Fatal("missing reverse coverage")
	}
	s.Answers[1].Source.Problem = ""
	claims[0].Address = "198.51.100.1"
	if _, e = test(); e == nil {
		t.Fatal("out of scope claim")
	}
	claims = nil
	s.Network.Leases = nil
	if _, e = test(); e == nil {
		t.Fatal("missing lease data")
	}
	s.Network.Leases = []ddi.Lease{}
	now = now.Add(time.Minute)
	if _, e = test(); e == nil {
		t.Fatal("stale site")
	}
}
