// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func keep(t *testing.T, name string, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

type cloudCase struct {
	site  Config
	grant Grant
	srv   *standin.Server
	store *standin.Memory
}

var cloudProviders = []string{"route53", "azure", "google", "cloudflare"}

func newCloud(t *testing.T, provider string, private bool) cloudCase {
	t.Helper()
	soa := "ns1.example. host.example. 1 7200 900 1209600 86400"
	store := &standin.Memory{Zones: map[string][]standin.Set{
		"lab.test.": {
			{Name: "lab.test.", Type: "SOA", TTL: 900, Values: []string{soa}},
			{Name: "lab.test.", Type: "NS", TTL: 900, Values: []string{"ns1.example."}},
			{Name: "plotter.lab.test.", Type: "A", TTL: 300, Values: []string{"192.0.2.46"}},
			{Name: "shared.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.89", "192.0.2.50"}},
			{Name: "www.lab.test.", Type: "CNAME", TTL: 300, Values: []string{"plotter.lab.test."}},
			{Name: "owner.lab.test.", Type: "TXT", TTL: 300, Values: []string{`"preserve me"`}},
		},
		"2.0.192.in-addr.arpa.": {
			{Name: "2.0.192.in-addr.arpa.", Type: "SOA", TTL: 900, Values: []string{soa}},
			{Name: "45.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 300, Values: []string{"unexpected.lab.test."}},
		},
	}}
	s := &standin.Server{Provider: provider, Store: store, Private: private, PageSize: 2}
	web := httptest.NewServer(s)
	t.Cleanup(web.Close)
	c := &Cloud{Provider: provider, Endpoint: web.URL, Private: private}
	var read, write any
	switch provider {
	case "route53":
		s.Zones = map[string]string{"ZFORWARD": "lab.test.", "ZREVERSE": "2.0.192.in-addr.arpa."}
		s.Accounts = []standin.Account{{ID: "AKIASYNTHETICREAD", Secret: "synthetic-secret-read"}, {ID: "AKIASYNTHETICWRIT", Secret: "synthetic-secret-write", Write: true}}
		read, write = awsKey{"AKIASYNTHETICREAD", "synthetic-secret-read", ""}, awsKey{"AKIASYNTHETICWRIT", "synthetic-secret-write", "session"}
	case "azure":
		s.Zones = map[string]string{"lab.test": "lab.test.", "2.0.192.in-addr.arpa": "2.0.192.in-addr.arpa."}
		s.Accounts = []standin.Account{{ID: "reader", Secret: "r"}, {ID: "writer", Secret: "w", Write: true}}
		c.Account, c.TokenURL = "sub-1/dns-rg", web.URL+"/signin"
		read, write = map[string]string{"TenantID": "tenant-1", "ClientID": "reader", "ClientSecret": "r"}, map[string]string{"TenantID": "tenant-1", "ClientID": "writer", "ClientSecret": "w"}
	case "google":
		s.Zones = map[string]string{"lab-forward": "lab.test.", "lab-reverse": "2.0.192.in-addr.arpa."}
		c.Account, c.TokenURL = "project-1", web.URL+"/signin/token"
		account := func(id string, w bool) map[string]string {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
			der, _ := x509.MarshalPKCS8PrivateKey(key)
			s.Accounts = append(s.Accounts, standin.Account{ID: id, Public: &key.PublicKey, Write: w})
			return map[string]string{"type": "service_account", "client_email": id, "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://198.51.100.1/steal"}
		}
		read, write = account("reader@project-1.example", false), account("writer@project-1.example", true)
	case "cloudflare":
		s.Zones = map[string]string{"cf-forward": "lab.test.", "cf-reverse": "2.0.192.in-addr.arpa."}
		s.Accounts = []standin.Account{{Secret: "synthetic-cloudflare-token"}}
		read = map[string]string{"Token": "synthetic-cloudflare-token"}
	}
	for id, zone := range s.Zones {
		if zone == "lab.test." {
			c.Forward = id
		} else {
			c.Reverse = id
		}
	}
	c.CredentialFile = keep(t, "read.json", read)
	scope := ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	return cloudCase{
		site:  Config{Scope: scope, Cloud: c, Socket: "/run/kea.sock", Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53"},
		grant: Grant{Scope: scope, Socket: "/run/w.sock", Lock: "/run/lock", Exclusive: true, UpdateKeyFile: keep(t, "write.json", write)},
		srv:   s, store: store,
	}
}

func find(records []ddi.Record, name, typ string) ddi.Record {
	i := slices.IndexFunc(records, func(r ddi.Record) bool { return r.Name == name && r.Type == typ })
	if i < 0 {
		return ddi.Record{}
	}
	return records[i]
}

func TestCloudZoneRead(t *testing.T) {
	for _, p := range cloudProviders {
		t.Run(p, func(t *testing.T) {
			x := newCloud(t, p, p == "azure")
			if err := x.site.Validate(); err != nil {
				t.Fatal(err)
			}
			x.srv.Throttle = 2
			got, err := x.site.ReadZone(context.Background(), "lab.test.")
			if err != nil {
				t.Fatal(err)
			}
			if want := map[string]int{"cloudflare": 5}[p]; len(got) != max(want, 6*btoi(want == 0)) {
				t.Fatal("missing pages", len(got), got)
			}
			if r := find(got, "shared.lab.test.", "A"); !r.ManagedType || r.TTL != 20 || !slices.Equal(r.Values, []string{"192.0.2.50", "192.0.2.89"}) {
				t.Fatal("shared set", r)
			}
			if r := find(got, "www.lab.test.", "CNAME"); r.ManagedType || !slices.Equal(r.Values, []string{"plotter.lab.test."}) {
				t.Fatal("alias record", r)
			}
			if r := find(got, "owner.lab.test.", "TXT"); !strings.Contains(strings.Join(r.Values, ""), "preserve me") {
				t.Fatal("text record", r)
			}
			back, err := x.site.ReadZone(context.Background(), "2.0.192.in-addr.arpa.")
			if err != nil || find(back, "45.2.0.192.in-addr.arpa.", "PTR").Values[0] != "unexpected.lab.test." {
				t.Fatal(back, err)
			}
			if _, err := x.site.ReadZone(context.Background(), "other.test."); err == nil {
				t.Fatal("read outside the scope")
			}
			if x.srv.Writes != 0 {
				t.Fatal("a read changed the zone")
			}
		})
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestCloudReadFailsClosed(t *testing.T) {
	for _, p := range cloudProviders {
		t.Run(p, func(t *testing.T) {
			ctx := context.Background()
			x := newCloud(t, p, false)
			x.srv.Tamper = func(page int, sets []standin.Set) []standin.Set {
				if page == 1 && len(sets) > 0 {
					sets[0] = standin.Set{Name: "plotter.lab.test.", Type: "A", TTL: 300, Values: []string{"192.0.2.46"}}
					if p == "azure" || p == "cloudflare" {
						return sets[:0]
					}
				}
				return sets
			}
			if _, err := x.site.ReadZone(ctx, "lab.test."); err == nil {
				t.Fatal("accepted a zone that changed during the read")
			}
			x.srv.Set(func(v *standin.Server) { v.Tamper, v.Throttle = nil, 100 })
			ended, cancel := context.WithTimeout(ctx, 3*time.Second)
			if _, err := x.site.ReadZone(ended, "lab.test."); err == nil || !strings.Contains(err.Error(), "rate limit") {
				t.Fatal("throttling", err)
			}
			cancel()
			x.srv.Set(func(v *standin.Server) {
				v.Throttle = 0
				for id := range v.Zones {
					v.Zones[id] = "elsewhere.test."
				}
			})
			if _, err := x.site.ReadZone(ctx, "lab.test."); err == nil {
				t.Fatal("accepted another zone under this identifier")
			}
			if p != "cloudflare" {
				y := newCloud(t, p, true)
				y.site.Cloud.Private = false
				if _, err := y.site.ReadZone(ctx, "lab.test."); err == nil {
					t.Fatal("mistook a private zone for a public one")
				}
			}
			z := newCloud(t, p, false)
			for i := range z.srv.Accounts {
				z.srv.Accounts[i] = standin.Account{ID: "someone-else", Secret: "different"}
			}
			if _, err := z.site.ReadZone(ctx, "lab.test."); err == nil || !strings.Contains(err.Error(), "refused these credentials") {
				t.Fatal("credentials", err)
			}
		})
	}
}

func TestCloudPoliciesAreNeverManaged(t *testing.T) {
	for p, policy := range map[string]string{"route53": "alias", "azure": "alias", "google": "routing", "cloudflare": "proxied"} {
		t.Run(p, func(t *testing.T) {
			x := newCloud(t, p, false)
			sets := x.store.Zones["lab.test."]
			sets[2].Policy = policy
			if p == "route53" {
				sets = append(sets, standin.Set{Name: "w.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.1"}, Policy: "weighted", Note: "blue"},
					standin.Set{Name: "w.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.2"}, Policy: "weighted", Note: "green"},
					standin.Set{Name: "*.apps.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.3"}})
			}
			x.store.Zones["lab.test."] = sets
			got, err := x.site.ReadZone(context.Background(), "lab.test.")
			if err != nil {
				t.Fatal(err)
			}
			if r := find(got, "plotter.lab.test.", "A"); r.Policy == "" || r.ManagedType {
				t.Fatal("policy hidden", r)
			}
			if p == "route53" {
				n := 0
				for _, r := range got {
					if r.Name == "w.lab.test." && strings.HasPrefix(r.Policy, "routing policy ") {
						n++
					}
				}
				if n != 2 || find(got, "*.apps.lab.test.", "A").Name == "" {
					t.Fatal("weighted or wildcard sets", got)
				}
			}
		})
	}
}

func TestCloudWritesAreConditional(t *testing.T) {
	for _, p := range cloudProviders[:3] {
		for _, private := range []bool{false, true} {
			t.Run(p, func(t *testing.T) {
				ctx := context.Background()
				x := newCloud(t, p, private)
				if err := x.site.Publish(ctx, ddi.Assignment{Name: "x.lab.test.", Address: "192.0.2.51"}, false, ddi.PublishTTL); err == nil {
					t.Fatal("an observing site wrote")
				}
				w, err := x.site.Writer(x.grant)
				if err != nil || x.site.Cloud.managed || w.Cloud.updateFile == "" {
					t.Fatal("grant", err)
				}
				a := ddi.Assignment{Name: "printer-07.lab.test.", Address: "192.0.2.50"}
				for _, reverse := range []bool{false, true} {
					if err := w.Publish(ctx, a, reverse, ddi.PublishTTL); err != nil {
						t.Fatal(err)
					}
					if err := w.Publish(ctx, a, reverse, ddi.PublishTTL); !errors.Is(err, ErrPrerequisite) {
						t.Fatal("published twice", err)
					}
				}
				back, err := x.site.ReadZone(ctx, "2.0.192.in-addr.arpa.")
				if r := find(back, "50.2.0.192.in-addr.arpa.", "PTR"); err != nil || r.TTL != ddi.PublishTTL || !slices.Equal(r.Values, []string{"printer-07.lab.test."}) {
					t.Fatal(r, err)
				}
				if err := w.Publish(ctx, ddi.Assignment{Name: "www.lab.test.", Address: "192.0.2.50"}, false, ddi.PublishTTL); !errors.Is(err, ErrPrerequisite) {
					t.Fatal("published beside a CNAME", err)
				}
				// Another writer takes the name after our read and before the write.
				fire := func(set standin.Set) {
					x.srv.Set(func(v *standin.Server) {
						v.Before = func(string) error {
							v.Before = nil
							z := x.store.Zones["lab.test."]
							x.store.Zones["lab.test."] = append(slices.DeleteFunc(z, func(s standin.Set) bool { return s.Name == set.Name }), set)
							return nil
						}
					})
				}
				fire(standin.Set{Name: "raced.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.77"}})
				if err := w.Publish(ctx, ddi.Assignment{Name: "raced.lab.test.", Address: "192.0.2.51"}, false, ddi.PublishTTL); !errors.Is(err, ErrPrerequisite) {
					t.Fatal("overwrote a rival", err)
				}
				zone, _ := x.site.ReadZone(ctx, "lab.test.")
				if r := find(zone, "raced.lab.test.", "A"); !slices.Equal(r.Values, []string{"192.0.2.77"}) {
					t.Fatal("rival record lost", r)
				}
				shared := find(zone, "shared.lab.test.", "A")
				m := ddi.Removal{Before: shared, Remove: "192.0.2.50", After: []string{"192.0.2.89"}}
				if p != "azure" { // The Azure tag is read inside the same call.
					fire(standin.Set{Name: "shared.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.50", "192.0.2.89", "192.0.2.90"}})
					if err := w.Withdraw(ctx, m); !errors.Is(err, ErrPrerequisite) {
						t.Fatal("withdrew from a changed set", err)
					}
				}
				x.srv.Set(func(v *standin.Server) { v.Before = nil })
				x.store.Apply("lab.test.", []standin.Set{{Name: "shared.lab.test.", Type: "A"}}, []standin.Set{{Name: "shared.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.89", "192.0.2.50"}}})
				if err := w.Withdraw(ctx, m); err != nil {
					t.Fatal(err)
				}
				zone, _ = x.site.ReadZone(ctx, "lab.test.")
				if r := find(zone, "shared.lab.test.", "A"); !slices.Equal(r.Values, []string{"192.0.2.89"}) || r.TTL != 20 {
					t.Fatal("foreign value not kept", r)
				}
				last := ddi.Removal{Before: find(back, "50.2.0.192.in-addr.arpa.", "PTR"), Remove: "printer-07.lab.test.", After: nil}
				x.srv.Set(func(v *standin.Server) { v.After = func(string) bool { return true } })
				if err := w.Withdraw(ctx, last); err == nil || errors.Is(err, ErrPrerequisite) {
					t.Fatal("a lost reply must stay uncertain", err)
				}
				x.srv.Set(func(v *standin.Server) { v.After = nil })
				if err := w.Withdraw(ctx, last); err != nil {
					t.Fatal("reconciling a finished removal", err)
				}
				// The read credential must not be able to write.
				w.Cloud.updateFile = x.site.Cloud.CredentialFile
				if err := w.Publish(ctx, ddi.Assignment{Name: "no.lab.test.", Address: "192.0.2.52"}, false, ddi.PublishTTL); err == nil || errors.Is(err, ErrPrerequisite) {
					t.Fatal("wrote with the read credential", err)
				}
			})
		}
	}
}

func TestCloudGrantsAndProfiles(t *testing.T) {
	x := newCloud(t, "route53", false)
	for name, edit := range map[string]func(*Grant){
		"same credential": func(g *Grant) { g.UpdateKeyFile = x.site.Cloud.CredentialFile },
		"no credential":   func(g *Grant) { g.UpdateKeyFile = "" },
		"update address":  func(g *Grant) { g.API = "127.0.0.1:1" },
		"shared":          func(g *Grant) { g.Exclusive = false },
	} {
		g := x.grant
		edit(&g)
		if _, err := x.site.Writer(g); err == nil {
			t.Fatal("accepted", name)
		}
	}
	cf := newCloud(t, "cloudflare", false)
	cf.grant.UpdateKeyFile = "/other"
	if _, err := cf.site.Writer(cf.grant); !errors.Is(err, ErrCloudflareReadOnly) {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Cloud){
		"provider":     func(c *Cloud) { c.Provider = "other" },
		"path in zone": func(c *Cloud) { c.Forward = "Z1/../../x" },
		"same zones":   func(c *Cloud) { c.Reverse = c.Forward },
		"plain http":   func(c *Cloud) { c.Endpoint = "http://route53.example" },
		"account":      func(c *Cloud) { c.Account = "unused" },
		"relative key": func(c *Cloud) { c.CredentialFile = "key" },
	} {
		c := *x.site.Cloud
		edit(&c)
		if c.validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}

// Published AWS Signature Version 4 test suite, case get-vanilla.
func TestSignatureVersion4(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	awsKey{"AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", ""}.sign(r, nil, "us-east-1", "service", at)
	if !strings.HasSuffix(r.Header.Get("Authorization"), "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31") {
		t.Fatal(r.Header.Get("Authorization"))
	}
}
