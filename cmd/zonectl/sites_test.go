// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

func digest(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

const (
	sharedToken = "synthetic-operator-token-for-two-sites-000"
	otherToken  = "synthetic-token-for-another-tenant-0000000"
)

func testSite(tenant, name, prefix, reverse string, id int, users ...User) *Server {
	return &Server{Users: users, Provider: provider.Config{Scope: ddi.Scope{Tenant: tenant, Site: name, Domain: "office", View: "internal", Prefix: prefix, Zone: "lab.test.", Reverse: reverse, SubnetID: id}}}
}

func TestEstateRoutesOnlyToAuthorizedSites(t *testing.T) {
	east := testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, User{"ops", "operator", digest(sharedToken)})
	west := testSite("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8, User{"ops", "observer", digest(sharedToken)})
	foreign := testSite("b", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, User{"ops", "operator", digest(otherToken)})
	e, err := newEstate([]*Server{east, west, foreign})
	if err != nil {
		t.Fatal(err)
	}
	call := func(token, site, path string) (int, string) {
		r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if site != "" {
			r.Header.Set("Zonectl-Site", site)
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	code, body := call(sharedToken, "", "sites")
	var list []siteEntry
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list) != 2 || list[0].Role != "operator" || list[1].Role != "observer" || strings.Contains(body, `"b"`) {
		t.Fatal("wrong site list", code, body)
	}
	if code, _ = call(sharedToken, "", "identity"); code != 400 {
		t.Fatal("guessed a site", code)
	}
	for _, s := range list {
		code, body = call(sharedToken, s.ID, "identity")
		if code != 200 || !strings.Contains(body, `"Role":"`+s.Role+`"`) {
			t.Fatal("wrong role on site", s.Site, body)
		}
	}
	unknown, missing := siteID(foreign.Provider.Scope), "000000000000"
	c1, b1 := call(sharedToken, unknown, "identity")
	c2, b2 := call(sharedToken, missing, "identity")
	if c1 != 404 || c1 != c2 || b1 != b2 {
		t.Fatal("another tenant's site is distinguishable", c1, b1, c2, b2)
	}
	if code, _ = call(otherToken, "", "identity"); code != 200 {
		t.Fatal("a single site needs no choice", code)
	}
	if code, _ = call("synthetic-unknown-token-000000000000000000", unknown, "sites"); code != 401 {
		t.Fatal("unknown token accepted", code)
	}
	// Fill one site. The other must still answer.
	for range siteSlots {
		e.sites[0].slots <- struct{}{}
	}
	if code, _ = call(sharedToken, list[1].ID, "identity"); code != 200 {
		t.Fatal("a stalled site blocked another", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/identity", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+sharedToken)
	r.Header.Set("Zonectl-Site", list[0].ID)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	if w.Body.Len() != 0 {
		t.Fatal("exceeded the site limit")
	}
}

func TestEstateRefusesUnsafeCombinations(t *testing.T) {
	ops := User{"ops", "operator", digest(sharedToken)}
	grant := func(s *Server, socket, lock string) *Server {
		s.Execution = provider.Grant{Scope: s.Provider.Scope, API: "127.0.0.1:8083", Socket: socket, Lock: lock, Exclusive: true}
		return s
	}
	east := func() *Server { return testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, ops) }
	half := func() *Server { return testSite("a", "half", "192.0.2.128/25", "2.0.192.in-addr.arpa.", 9, ops) }
	west := func() *Server { return testSite("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8, ops) }
	for name, bad := range map[string][]*Server{
		"none":                 {},
		"same site twice":      {east(), east()},
		"two writers overlap":  {grant(east(), "/k1", "/l1"), grant(half(), "/k2", "/l2")},
		"separate locks":       {grant(east(), "/k", "/l1"), grant(west(), "/k", "/l2")},
		"token in two tenants": {east(), testSite("b", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, ops)},
		"token for two people": {east(), testSite("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8, User{"other", "operator", digest(sharedToken)})},
	} {
		if _, err := newEstate(bad); err == nil {
			t.Fatal("accepted", name)
		}
	}
	if _, err := newEstate([]*Server{grant(east(), "/k", "/l"), grant(west(), "/k", "/l")}); err != nil {
		t.Fatal("two subnets on one Kea server", err)
	}
	if _, err := newEstate([]*Server{grant(east(), "/k", "/l"), half()}); err != nil {
		t.Fatal("observing an overlapping subnet", err)
	}
}

// Without a database every site is unreadable. Each one must still be listed.
func TestCrossSiteReadsNameUnreadableSites(t *testing.T) {
	ops := User{"ops", "operator", digest(sharedToken)}
	e, err := newEstate([]*Server{
		testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, ops),
		testSite("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8, ops),
		testSite("b", "secret", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, User{"x", "operator", digest(otherToken)}),
	})
	if err != nil {
		t.Fatal(err)
	}
	conf, _ := pgxpool.ParseConfig("host=/nonexistent user=x dbname=x")
	pool, err := pgxpool.NewWithConfig(context.Background(), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for _, s := range e.sites {
		s.DB = store.DB{Scope: s.Provider.Scope, Pool: pool}
	}
	for _, path := range []string{"overview", "find?q=printer"} {
		r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/"+path, nil)
		r.Header.Set("Authorization", "Bearer "+sharedToken)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		var got []struct{ Site, Problem string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 2 || got[0].Site != "east" || got[1].Site != "west" || got[0].Problem == "" || got[1].Problem == "" || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/find?q=", nil)
	r.Header.Set("Authorization", "Bearer "+sharedToken)
	w := httptest.NewRecorder()
	if e.ServeHTTP(w, r); w.Code != 400 {
		t.Fatal("accepted an empty search", w.Code)
	}
}
