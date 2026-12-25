// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// recursor imitates the API of a PowerDNS Recursor.
type recursor struct {
	mu     sync.Mutex
	allow  []string
	refuse bool
	puts   int
}

func (r *recursor) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := strings.TrimPrefix(q.URL.Path, "/api/v1/servers/localhost")
	switch {
	case q.Header.Get("X-API-Key") != `"synthetic"`:
		w.WriteHeader(401)
	case path == "/zones" && q.Method == "GET":
		w.Write([]byte(`[{"name":"lab.test.","kind":"Forwarded","recursion_desired":false,"servers":["192.0.2.10:5300"]},{"name":"own.test.","kind":"Native","servers":[]}]`))
	case path == "/rpzstatistics":
		w.Write([]byte(`{"policy.test":{"last_update":1798173279,"records":5,"serial":7,"transfers_failed":0}}`))
	case path == "/config/allow-from":
		if q.Method == "PUT" {
			var in struct {
				Value []string
			}
			json.NewDecoder(q.Body).Decode(&in)
			if r.refuse {
				w.WriteHeader(422)
				w.Write([]byte(`{"error":"Config Option \"api-config-dir\" must be set"}`))
				return
			}
			r.allow = in.Value
			r.puts++
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "allow-from", "type": "ConfigSetting", "value": r.allow})
	default:
		w.WriteHeader(404)
	}
}

func TestResolverAccessList(t *testing.T) {
	api := &recursor{allow: []string{"192.0.2.0/24", "127.0.0.0/8"}}
	web := httptest.NewServer(api)
	defer web.Close()
	c := newCloud(t, "route53", false).site
	c.Access = &ResolverAPI{strings.TrimPrefix(web.URL, "http://"), keep(t, "key", "synthetic")}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.Secrets(), c.Access.KeyFile) || !c.WritesRecord(ddi.AccessType) || c.WritesRecord(ddi.PolicyType) {
		t.Fatal("wrong properties")
	}
	list, err := c.RecordZones(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(r ddi.Record) bool { return r.Type == ddi.AccessType })
	if i < 0 || !slices.Equal(list[i].Values, []string{"127.0.0.0/8", "192.0.2.0/24"}) {
		t.Fatal(list)
	}
	set := ddi.SetChange{Zone: ddi.AccessName, Name: ddi.AccessName, Type: ddi.AccessType, Before: was(0, "127.0.0.0/8", "192.0.2.0/24"), After: was(0, "10.0.0.0/8", "127.0.0.0/8", "192.0.2.0/24")}
	if a := c.Seen(t.Context(), []ddi.SetChange{set}, c.Resolver); a[0].State != "old" {
		t.Fatal(a)
	}
	if err = c.ChangeSets(t.Context(), []ddi.SetChange{set}); err != nil {
		t.Fatal(err)
	}
	if a := c.Seen(t.Context(), []ddi.SetChange{set}, c.Resolver); a[0].State != "new" {
		t.Fatal(a)
	}
	// Someone else changed the list meanwhile.
	if err = c.ChangeSets(t.Context(), []ddi.SetChange{set}); !errors.Is(err, ErrPrerequisite) || api.puts != 1 {
		t.Fatal(err, api.puts)
	}
	api.refuse = true
	var no Refusal
	if err = c.ChangeSets(t.Context(), ddi.Reverse([]ddi.SetChange{set})); !errors.As(err, &no) || !strings.Contains(no.Reason, "api-config-dir") {
		t.Fatal(err)
	}
	if f, err := c.Access.Forwards(t.Context()); err != nil || len(f) != 1 || f["lab.test."][0] != "192.0.2.10:5300" {
		t.Fatal(f, err)
	}
	c.Access.API = "192.0.2.9:8082"
	if c.Validate() == nil {
		t.Error("accepted an API on another host")
	}
}

func TestPolicyZoneAtPowerDNS(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	rules := map[string]string{"ads.example.policy.test.": "."}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		zone := strings.TrimPrefix(r.URL.Path, "/api/v1/servers/localhost/zones/")
		if r.Method == http.MethodPatch {
			raw := new(strings.Builder)
			var in any
			json.NewDecoder(r.Body).Decode(&in)
			json.NewEncoder(raw).Encode(in)
			sent = append(sent, zone+" "+raw.String())
			w.WriteHeader(204)
			return
		}
		sets := []any{map[string]any{"name": zone, "type": "SOA", "ttl": 60, "records": []any{map[string]any{"content": "a. b. 1 2 3 4 5"}}}}
		if zone == "policy.test." {
			for name, to := range rules {
				sets = append(sets, map[string]any{"name": name, "type": "CNAME", "ttl": 60, "records": []any{map[string]any{"content": to}}})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"name": zone, "rrsets": sets})
	}))
	defer web.Close()
	c := newCloud(t, "route53", false).site
	c.Cloud, c.API, c.KeyFile, c.Policy = nil, strings.TrimPrefix(web.URL, "http://"), keep(t, "key", "synthetic"), "policy.test."
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	list, err := c.RecordZones(t.Context())
	if err != nil || !slices.ContainsFunc(list, func(r ddi.Record) bool {
		return r.Type == ddi.PolicyType && r.Zone == "policy.test." && r.Name == "ads.example.policy.test." && slices.Equal(r.Values, []string{"block"})
	}) {
		t.Fatal(list, err)
	}
	rule := ddi.SetChange{Zone: "policy.test.", Name: "ads.example.policy.test.", Type: ddi.PolicyType, Before: was(60, "block"), After: was(60, "redirect 192.0.2.80")}
	if err = c.ChangeSets(t.Context(), []ddi.SetChange{rule}); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "policy.test. ") || strings.Index(sent[0], `"DELETE"`) > strings.Index(sent[0], `"REPLACE"`) || !strings.Contains(sent[0], "192.0.2.80") || strings.Contains(sent[0], "POLICY") {
		t.Fatal(sent)
	}
	stale := rule
	stale.Before = was(60, "allow")
	if err = c.ChangeSets(t.Context(), []ddi.SetChange{stale}); !errors.Is(err, ErrPrerequisite) || len(sent) != 1 {
		t.Fatal(err, sent)
	}
	bad := rule
	bad.Zone, bad.Name = "lab.test.", "x.lab.test."
	if c.ChangeSets(t.Context(), []ddi.SetChange{bad}) == nil {
		t.Error("wrote a rule into an ordinary zone")
	}
	bad = recordSet("x.policy.test.", "A", nil, was(60, "192.0.2.1"))
	bad.Zone = "policy.test."
	if c.ChangeSets(t.Context(), []ddi.SetChange{bad}) == nil {
		t.Error("wrote an ordinary record into the policy zone")
	}
	for _, name := range []string{"lab.test.", "policy.test", "test."} {
		c.Policy = name
		if c.Validate() == nil {
			t.Error("accepted the policy zone", name)
		}
	}
}

// Only the version of the policy that the DNS server has now counts as loaded.
func TestPolicyVersionAtTheResolver(t *testing.T) {
	resolver := httptest.NewServer(&recursor{allow: []string{"192.0.2.0/24"}})
	defer resolver.Close()
	serial := "7"
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"name": "policy.test.", "rrsets": []any{map[string]any{"name": "policy.test.", "type": "SOA", "ttl": 60, "records": []any{map[string]any{"content": "a. b. " + serial + " 2 3 4 5"}}}}})
	}))
	defer auth.Close()
	c := newCloud(t, "route53", false).site
	c.Cloud, c.API, c.KeyFile, c.Policy = nil, strings.TrimPrefix(auth.URL, "http://"), keep(t, "key", "synthetic"), "policy.test."
	if _, ok := c.PolicyLoaded(t.Context()); ok {
		t.Error("knows the version of a resolver without its API")
	}
	c.Access = &ResolverAPI{strings.TrimPrefix(resolver.URL, "http://"), c.KeyFile}
	if since, ok := c.PolicyLoaded(t.Context()); !ok || since.Unix() != 1798173279 {
		t.Error(since, ok)
	}
	serial = "8"
	if since, ok := c.PolicyLoaded(t.Context()); !ok || !since.IsZero() {
		t.Error("an older version counts as loaded", since, ok)
	}
}

func TestResolverObeysRules(t *testing.T) {
	c := Config{Scope: ddi.Scope{Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}, Policy: "policy.test.", Authority: "192.0.2.10:53", Resolver: "192.0.2.11:53"}
	var mu sync.Mutex
	state := "block"
	servers(t, map[string]dns.HandlerFunc{c.Resolver: func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		defer mu.Unlock()
		m := new(dns.Msg).SetReply(q)
		m.RecursionAvailable = true
		if q.Question[0].Name == "lab.test." {
			w.WriteMsg(m)
			return
		}
		switch state {
		case "block":
			m.Rcode = dns.RcodeNameError
		case "drop":
			w.Close()
			return
		case "real":
			m.Answer = []dns.RR{rr(t, q.Question[0].Name+" 30 IN A 198.51.100.7")}
		case "redirect":
			m.Answer = []dns.RR{rr(t, q.Question[0].Name+" 30 IN A 192.0.2.80")}
		}
		w.WriteMsg(m)
	}})
	rule := func(before, after string) ddi.SetChange {
		x := ddi.SetChange{Zone: "policy.test.", Name: "*.ads.example.policy.test.", Type: ddi.PolicyType}
		if before != "" {
			x.Before = was(60, before)
		}
		if after != "" {
			x.After = was(60, after)
		}
		return x
	}
	for _, tc := range []struct{ state, before, after, want string }{
		{"block", "", "block", "new"}, {"real", "", "block", "old"}, {"empty", "", "empty", "new"}, {"drop", "", "drop", "new"}, {"redirect", "", "redirect 192.0.2.80", "new"}, {"real", "", "redirect 192.0.2.80", "old"},
		{"block", "block", "", "unclear"}, {"real", "block", "", "new"}, {"empty", "empty", "", "unclear"}, {"redirect", "redirect 192.0.2.80", "", "old"}, {"real", "redirect 192.0.2.80", "", "new"}, {"block", "", "", "new"},
	} {
		mu.Lock()
		state = tc.state
		mu.Unlock()
		if a := c.Seen(t.Context(), []ddi.SetChange{rule(tc.before, tc.after)}, c.Resolver)[0]; a.State != tc.want {
			t.Errorf("%+v: %+v", tc, a)
		}
	}
}
