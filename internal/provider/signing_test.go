// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func signedSite(t *testing.T) (*standin.Signer, Config, []DomainWatch) {
	t.Helper()
	s := standin.NewSigner("lab.test.")
	web := httptest.NewServer(s)
	t.Cleanup(web.Close)
	c := newCloud(t, "route53", false).site
	c.Cloud, c.API, c.KeyFile, c.Resolver = nil, strings.TrimPrefix(web.URL, "http://"), keep(t, "key", "synthetic"), "192.0.2.22:53"
	servers(t, map[string]dns.HandlerFunc{"192.0.2.10:53": s.Serve("first"), "192.0.2.12:53": s.Serve("second"), "192.0.2.20:53": s.Serve("parent"), "192.0.2.22:53": s.Serve("resolver")})
	watch := []DomainWatch{{Name: "lab.test.", Parents: []string{"192.0.2.20:53"}, Servers: []string{"192.0.2.10:53", "192.0.2.12:53"}, Validator: "192.0.2.22:53"}}
	if err := ValidateDomains(watch); err != nil {
		t.Fatal(err)
	}
	return s, c, watch
}

func TestSigningKeysAtPowerDNS(t *testing.T) {
	s, c, watch := signedSite(t)
	ctx := t.Context()
	if !c.WritesKeys(Grant{Keys: true}) || c.WritesKeys(Grant{}) {
		t.Fatal("wrong grant")
	}
	look := func() ddi.DomainCheck { return c.CheckDomains(ctx, watch)[0] }
	if x := look(); x.Validation != ddi.Insecure || !x.Complete() || x.Servers[0].Keys != 0 {
		t.Fatalf("%+v", x)
	}
	if err := c.AddKey(ctx, "lab.test.", 13); err != nil {
		t.Fatal(err)
	}
	if err := c.Resigned(ctx, "lab.test.", true); err != nil || !s.Signed || s.Raised != 1 {
		t.Fatal(err, s.Signed, s.Raised)
	}
	keys, err := c.Keys(ctx, "lab.test.")
	if err != nil || len(keys) != 1 || keys[0].Role != "csk" || !keys[0].Active || !keys[0].Published || keys[0].DS != s.KeyDS()[0] {
		t.Fatal(keys, err)
	}
	x := look()
	for _, v := range x.Servers {
		if !slices.Equal(v.Published, s.KeyDS()) || !slices.Equal(v.Signing, s.KeyDS()) || !slices.Equal(v.Data, s.KeyDS()) || v.KeyTTL != 1 {
			t.Fatalf("%+v", v)
		}
	}
	// The parent names the key, then a wrong one.
	s.Do(func(s *standin.Signer) { s.DS = []string{keys[0].DS} })
	if x = look(); x.Validation != ddi.Secure || x.Parents[0].DSTTL != 1 || x.Servers[1].Linked[0] != keys[0].DS {
		t.Fatalf("%+v", x)
	}
	wrong := "4711 13 2 " + strings.Repeat("AB", 32)
	s.Do(func(s *standin.Signer) { s.DS = []string{wrong} })
	x = look()
	if x.Validation != ddi.Bogus || !slices.ContainsFunc(ddi.ProblemsWith(nil, &x, x.Source.Observed), func(a ddi.DomainAlert) bool {
		return strings.HasPrefix(a.Problem, "A validating resolver refuses this domain")
	}) {
		t.Fatalf("%+v", x)
	}
	for ds, want := range map[string]bool{keys[0].DS: true, wrong: false} {
		if ok, err := c.Resolves(ctx, []string{"192.0.2.99:53", "192.0.2.10:53"}, "lab.test.", []string{ds}); err != nil || ok != want {
			t.Error(ds, ok, err)
		}
	}
	if _, err := c.Resolves(ctx, []string{"192.0.2.99:53"}, "lab.test.", []string{wrong}); err == nil {
		t.Error("judged a zone that no server answers for")
	}
	// A second removal finds nothing to do.
	for range 2 {
		if err := c.RemoveKey(ctx, "lab.test.", keys[0].ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.RemoveKey(ctx, "lab.test.", "1/../../x"); err == nil {
		t.Error("accepted a path as a key number")
	}
	if _, err := c.Keys(ctx, "other.test."); err == nil {
		t.Error("read keys of another zone")
	}
	if err := c.Resigned(ctx, "lab.test.", true); err == nil {
		t.Error("prepared proofs for an unsigned zone")
	}
	watch[0].Validator = "resolver:53"
	if ValidateDomains(watch) == nil {
		t.Error("accepted a resolver by name")
	}
}
