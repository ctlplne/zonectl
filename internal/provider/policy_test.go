// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// recursor imitates the API of a PowerDNS Recursor 4.8. It writes a file for each
// zone that it gets and loads all of them again. If its own configuration has no
// line for a kind of zone, that fails, and the file stays.
type recursor struct {
	mu     sync.Mutex
	allow  []string
	refuse bool
	puts   int
	// lines tells whether its configuration has forward-zones-recurse (true) and
	// forward-zones (false).
	lines         map[bool]bool
	fixed         []resolverZone // from its own configuration
	files, loaded map[string]resolverZone
	flushed       []string
	lose          bool   // the next answer
	down          string // requests with this method fail
	config        map[string]string
}

func (r *recursor) load() {
	for _, z := range r.files {
		if !r.lines[z.Recurse] {
			return // "keeping original data"
		}
	}
	r.loaded = map[string]resolverZone{}
	for _, z := range r.fixed {
		r.loaded[z.Name] = z
	}
	for name, z := range r.files {
		r.loaded[name] = z
	}
}

func (r *recursor) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := strings.TrimPrefix(q.URL.Path, "/api/v1/servers/localhost")
	if r.loaded == nil {
		if r.lines == nil {
			r.lines = map[bool]bool{true: true, false: true}
		}
		if r.fixed == nil {
			r.fixed = []resolverZone{{Name: "lab.test.", Kind: "Forwarded", Servers: []string{"192.0.2.10:5300"}}, {Name: "own.test.", Kind: "Native"}, {Name: "10.in-addr.arpa.", Kind: "Native"}}
		}
		r.files = map[string]resolverZone{}
		r.load()
	}
	fail := func(text string) {
		w.WriteHeader(422)
		json.NewEncoder(w).Encode(map[string]string{"error": text})
	}
	id := strings.NewReplacer("=2E", ".", "=5F", "_", "=2F", "/").Replace(strings.TrimPrefix(path, "/zones/"))
	_, there := r.loaded[id]
	var in resolverZone
	if strings.HasPrefix(path, "/zones") && q.Method != "GET" && q.Method != "DELETE" {
		json.NewDecoder(q.Body).Decode(&in)
	}
	switch {
	case q.Header.Get("X-API-Key") != `"synthetic"`:
		w.WriteHeader(401)
	case q.Method == r.down, path == "/config" && r.config == nil:
		w.WriteHeader(500)
	case path == "/config":
		all := []map[string]any{{"name": "allow-from", "type": "ConfigSetting", "value": r.allow}}
		for name, value := range r.config {
			all = append(all, map[string]any{"name": name, "type": "ConfigSetting", "value": value})
		}
		json.NewEncoder(w).Encode(all)
	case path == "/zones" && q.Method == "GET":
		list := []resolverZone{}
		for _, name := range slices.Sorted(maps.Keys(r.loaded)) {
			list = append(list, r.loaded[name])
		}
		json.NewEncoder(w).Encode(list)
	case path == "/zones" && q.Method == "POST":
		if _, there := r.loaded[in.Name]; there {
			fail("Zone already exists")
			return
		}
		r.files[in.Name] = in
		r.load()
		if _, there := r.loaded[in.Name]; !there {
			fail("Could not find domain '" + strings.TrimSuffix(in.Name, ".") + "'")
			return
		}
		if r.lose {
			r.lose = false
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(201)
	case strings.HasPrefix(path, "/zones/") && !there:
		fail("Could not find domain '" + strings.TrimSuffix(id, ".") + "'")
	case strings.HasPrefix(path, "/zones/") && q.Method == "PUT":
		delete(r.files, id)
		r.files[in.Name] = in
		r.load()
		w.WriteHeader(204)
	case strings.HasPrefix(path, "/zones/") && q.Method == "DELETE":
		if _, ours := r.files[id]; !ours {
			fail("Deleting domain failed")
			return
		}
		delete(r.files, id)
		r.load()
		w.WriteHeader(204)
	case path == "/cache/flush" && q.Method == "PUT":
		r.flushed = append(r.flushed, q.URL.RawQuery)
		w.Write([]byte(`{"count":3,"result":"Flushed cache."}`))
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
	c.Access = &ResolverAPI{API: strings.TrimPrefix(web.URL, "http://"), KeyFile: keep(t, "key", "synthetic")}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.Secrets(), c.Access.KeyFile) || !c.WritesRecord(ddi.AccessType) || c.WritesRecord(ddi.PolicyType) {
		t.Fatal("wrong properties")
	}
	list := c.Settings(t.Context())
	i := slices.IndexFunc(list.Records, func(r ddi.Record) bool { return r.Type == ddi.AccessType })
	if i < 0 || !slices.Equal(list.Records[i].Values, []string{"127.0.0.0/8", "192.0.2.0/24"}) || len(list.Problems) != 1 || list.Problems[ddi.DHCPType] == "" {
		t.Fatal(list)
	}
	var err error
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
	c.Access = &ResolverAPI{API: strings.TrimPrefix(resolver.URL, "http://"), KeyFile: c.KeyFile}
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
