// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
)

// signs turns the site into one on PowerDNS whose zone has two name servers, a
// parent zone and a validating resolver.
func (b *bench) signs() *standin.Signer {
	b.t.Helper()
	s := standin.NewSigner("lab.test.")
	web := httptest.NewServer(s)
	b.t.Cleanup(web.Close)
	key := filepath.Join(b.t.TempDir(), "key")
	if err := os.WriteFile(key, []byte("synthetic"), 0600); err != nil {
		b.t.Fatal(err)
	}
	b.Provider.Cloud, b.Provider.API, b.Provider.KeyFile = nil, strings.TrimPrefix(web.URL, "http://"), key
	b.Execution.UpdateKeyFile, b.Execution.API, b.Execution.Keys = "", b.Provider.API, true
	b.Domains = []provider.DomainWatch{{Name: "lab.test.", Parents: []string{"192.0.2.20:53"}, Servers: []string{"192.0.2.10:53", "192.0.2.12:53"}, Validator: "192.0.2.22:53"}}
	listeners := map[string]*conns{}
	for addr, role := range map[string]string{"192.0.2.10:53": "first", "192.0.2.12:53": "second", "192.0.2.20:53": "parent", "192.0.2.22:53": "resolver"} {
		l := &conns{c: make(chan net.Conn), done: make(chan struct{})}
		listeners[addr] = l
		srv := &dns.Server{Listener: l, Handler: s.Serve(role)}
		go srv.ActivateAndServe()
		b.t.Cleanup(func() { srv.Shutdown() })
	}
	b.t.Cleanup(provider.SetDNSDialer(func(ctx context.Context, _, addr string) (net.Conn, error) {
		l := listeners[addr]
		if l == nil || b.dnsDown.Load() {
			return nil, errors.New("refused")
		}
		here, there := net.Pipe()
		select {
		case l.c <- there:
			return here, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}))
	return s
}

func (b *bench) key(who, action string, c keyRequest) keyRequest {
	b.t.Helper()
	var out keyRequest
	b.do(who, "signing", obj{"Action": action, "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": "test"}, 200, &out)
	return out
}

func (b *bench) askKey(who, id, kind string) keyRequest {
	b.t.Helper()
	var out keyRequest
	b.do(who, "signing", obj{"Action": "propose", "ID": id, "Zone": "lab.test.", "Kind": kind, "Revision": "", "Reason": "test"}, 200, &out)
	return out
}

// until repeats a step until the change got there. Waits last a few seconds.
func (b *bench) until(c keyRequest, action, step string) keyRequest {
	b.t.Helper()
	for range 60 {
		if c = b.key("netops", action, c); c.Step == step || c.State == step {
			return c
		}
		if c.Next.Needs && c.Next.Until == nil {
			b.t.Fatalf("waits for the parent zone: %+v", c.Next)
		}
		time.Sleep(200 * time.Millisecond)
	}
	b.t.Fatalf("no %s: %+v", step, c)
	return c
}

func (b *bench) signingNow(who string) signingReport {
	b.t.Helper()
	var out signingReport
	b.do(who, "signing", nil, 200, &out)
	return out
}

func TestKeyChangeLifecycle(t *testing.T) {
	b := newBench(t)
	s := b.signs()
	r := b.signingNow("netops")
	if len(r.Zones) != 1 || r.Zones[0].Text != "Not signed." || !slices.Equal(r.Zones[0].May, []string{"sign"}) || len(r.Changes) != 0 || r.Zones[0].LongestTTL != 1 {
		t.Fatalf("%+v", r)
	}
	ask := func(who, id, zone, kind string, code int) string {
		return b.do(who, "signing", obj{"Action": "propose", "ID": id, "Zone": zone, "Kind": kind, "Revision": "", "Reason": "test"}, code, nil)
	}
	contains(t, ask("developer", "key-0000", "other.test.", "sign", 409), "does not change the keys of this zone")
	contains(t, ask("developer", "key-0000", "lab.test.", "roll", 409), "This zone is not signed")
	ask("client", "key-0000", "lab.test.", "sign", 403)
	c := b.askKey("netops", "key-0001", "sign")
	if again := b.askKey("netops", "key-0001", "sign"); again.Revision != c.Revision || c.State != "proposed" {
		t.Fatal(again, c)
	}
	contains(t, ask("developer", "key-0001", "lab.test.", "sign", 409), "used for another key change")
	contains(t, ask("developer", "key-0002", "lab.test.", "sign", 409), "key-0001 for this zone is still open")
	// Nothing happens before another person approves.
	if x := b.key("netops", "next", c); x.State != "proposed" || len(s.Writes) != 0 {
		t.Fatal(x, s.Writes)
	}
	b.do("netops", "signing", obj{"Action": "approve", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": ""}, 403, nil)
	c = b.key("reviewer", "approve", c)
	b.do("developer", "signing", obj{"Action": "next", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": ""}, 403, nil)
	c = b.key("netops", "next", c)
	if c.New == nil || c.Step != "served" || c.Next.Until == nil || s.Raised != 1 || !s.Signed {
		t.Fatalf("%+v %v", c, s)
	}
	time.Sleep(time.Until(*c.Next.Until))
	if c = b.key("client", "check", c); !c.Next.Needs || c.Sheet != "action,name,type,ttl,value\nset,lab.test.,DS,,"+c.New.DS+"\n" {
		t.Fatalf("%+v", c)
	}
	s.Do(func(s *standin.Signer) { s.DS = []string{c.New.DS} })
	if c = b.key("netops", "next", c); c.State != "verified" || len(s.KeyDS()) != 1 {
		t.Fatalf("%+v", c)
	}
	if r = b.signingNow("developer"); !strings.HasPrefix(r.Zones[0].Text, "Signed.") || !slices.Equal(r.Zones[0].May, []string{"roll", "unsign"}) || r.Next != "Nothing is waiting for you." {
		t.Fatalf("%+v", r)
	}

	// The answer to the new key gets lost. The repeated step finds the key.
	old := s.KeyDS()[0]
	c = b.key("reviewer", "approve", b.askKey("developer", "key-0002", "roll"))
	s.Do(func(s *standin.Signer) {
		s.Writes = nil
		s.After = func(call string) bool { s.After = nil; return call == "POST /cryptokeys" }
	})
	contains(t, b.do("netops", "signing", obj{"Action": "next", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": ""}, 409, nil), "gave no clear answer")
	s.Lag(true)
	s.Do(func(s *standin.Signer) { s.Lagging = s.Lagging[:1] })
	if c = b.key("netops", "next", c); c.Step != "added" || !strings.Contains(c.Next.Text, "The name server 192.0.2.12:53 shows other keys") || len(s.KeyDS()) != 2 {
		t.Fatalf("%+v %v", c, s.KeyDS())
	}
	if n := slices.DeleteFunc(slices.Clone(s.Writes), func(w string) bool { return w != "POST /cryptokeys" }); len(n) != 1 {
		t.Fatal("made a second key", s.Writes)
	}
	s.Lag(false)
	c = b.until(c, "check", "served")
	time.Sleep(time.Until(*c.Until))
	if c = b.key("netops", "next", c); !c.Next.Needs || !strings.Contains(c.Next.Text, "in place of the old one") {
		t.Fatalf("%+v", c)
	}
	// A wrong DS record at the parent stops everything, and the old key stays.
	s.Do(func(s *standin.Signer) { s.DS = []string{"4711 13 2 " + strings.Repeat("AB", 32)} })
	if c = b.key("netops", "next", c); c.Next.Do != "" || !strings.Contains(c.Next.Text, "Nothing more happens until that is repaired. The parent zone must publish "+old) || len(s.KeyDS()) != 2 {
		t.Fatalf("%+v", c.Next)
	}
	if a := b.look(); len(a) != 1 || a[0].State != ddi.KeyState || a[0].Role != "operator" {
		t.Fatalf("%+v", a)
	}
	s.Do(func(s *standin.Signer) { s.DS = []string{c.New.DS} })
	c = b.until(c, "next", "verified")
	if now := s.KeyDS(); len(now) != 1 || now[0] == old {
		t.Fatal(now)
	}

	// Someone else adds a key while a change runs, and the operator goes back.
	c = b.key("reviewer", "approve", b.askKey("developer", "key-0003", "roll"))
	c = b.key("netops", "next", c)
	s.Do(func(s *standin.Signer) { s.Add() })
	if c = b.key("netops", "next", c); c.Next.Do != "" || !strings.Contains(c.Next.Text, "Someone else changed the keys") {
		t.Fatalf("%+v", c.Next)
	}
	contains(t, b.do("netops", "signing", obj{"Action": "stop", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": ""}, 400, nil), "Supply a reason")
	c = b.key("netops", "stop", c)
	if c = b.key("netops", "next", c); c.State != "stopping" || len(s.KeyDS()) != 3 {
		t.Fatalf("%+v", c)
	}
	last := b.Provider
	list, err := last.Keys(t.Context(), "lab.test.")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range list {
		if k.DS != c.New.DS && k.DS != c.Old[0].DS {
			if err = last.RemoveKey(t.Context(), "lab.test.", k.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if c = b.until(c, "next", "stopped"); !slices.Equal(s.KeyDS(), []string{c.Old[0].DS}) {
		t.Fatal(s.KeyDS())
	}

	// Signing ends in the opposite order. A freeze delays the removal.
	c = b.key("reviewer", "approve", b.askKey("developer", "key-0004", "unsign"))
	if c = b.key("netops", "next", c); !c.Next.Needs || !strings.HasSuffix(c.Sheet, "delete,lab.test.,DS,,\n") || len(s.KeyDS()) != 1 {
		t.Fatalf("%+v", c)
	}
	s.Do(func(s *standin.Signer) { s.DS = nil })
	b.do("netops", "freeze", obj{"ID": "freeze-01", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Holiday"}, 200, nil)
	c = b.key("netops", "next", c)
	time.Sleep(time.Until(*c.Until))
	contains(t, b.do("netops", "signing", obj{"Action": "next", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": ""}, 409, nil), "frozen until")
	b.do("reviewer", "unfreeze", obj{"ID": "freeze-01", "Reason": "done"}, 200, nil)
	if c = b.until(c, "next", "verified"); len(s.KeyDS()) != 0 {
		t.Fatal(s.KeyDS())
	}
	// No private key reached the history or an answer.
	if h := b.do("netops", "history", nil, 200, nil); s.Leaked == "" || strings.Contains(h, "Private-key-format") || strings.Contains(h, "privatekey") {
		t.Fatal("a private key was kept")
	}
	b.Execution.Keys = false
	if r = b.signingNow("netops"); len(r.Zones[0].May) != 0 || r.Zones[0].Writes {
		t.Fatalf("%+v", r.Zones[0])
	}
}

// A person can always close a change that can go neither on nor back, and a
// decision of someone else stops a step that was about to be sent.
func TestKeyChangeCanAlwaysBeClosed(t *testing.T) {
	b := newBench(t)
	s := b.signs()
	c := b.key("reviewer", "approve", b.askKey("developer", "key-0001", "sign"))
	list, err := b.keyChanges(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b.key("reviewer", "cancel", c)
	writer, err := b.Provider.Writer(b.Execution)
	if err != nil {
		t.Fatal(err)
	}
	z := b.domainsNow(t.Context(), b.Domains)[0]
	if _, err = b.sendKey(t.Context(), writer, list[0], z, "add", "netops", nil); !errors.Is(err, errAnotherStep) || len(s.KeyDS()) != 0 {
		t.Fatal("made a key for a cancelled change", err, s.KeyDS())
	}
	b.signingNow("netops") // The history is still readable.

	c = b.key("netops", "next", b.key("reviewer", "approve", b.askKey("developer", "key-0002", "sign")))
	s.Do(func(s *standin.Signer) { s.Add() })
	for _, who := range []string{"developer", "reviewer"} {
		b.do(who, "signing", obj{"Action": "abandon", "ID": c.ID, "Zone": "", "Kind": "", "Revision": c.Revision, "Reason": "x"}, 403, nil)
	}
	c = b.key("netops", "stop", c)
	if c = b.key("netops", "next", c); c.Next.Do != "" || !slices.Contains(c.May, "abandon") {
		t.Fatalf("%+v", c)
	}
	// The domain is no longer watched.
	watched := b.Domains
	b.Domains = nil
	if c = b.key("netops", "abandon", c); c.State != "abandoned" || len(s.KeyDS()) != 2 || c.Answer != "test" {
		t.Fatalf("%+v %v", c, s.KeyDS())
	}
	b.Domains = watched
	if r := b.signingNow("netops"); r.Changes[0].State != "abandoned" || !slices.Equal(r.Zones[0].May, []string{"roll", "unsign"}) {
		t.Fatalf("%+v", r)
	}
	if a := b.look(); len(a) != 0 {
		t.Fatalf("%+v", a)
	}
}

func (b *bench) look() []ddi.Attention {
	b.t.Helper()
	one := &estateSite{Server: b.Server, id: "bench"}
	return one.summary(b.t.Context(), siteEntry{ID: "bench", Role: "operator"}, time.Now(), nil).Attention
}

func TestKeyCommands(t *testing.T) {
	for line, want := range map[string]string{
		"key roll key-0001 LAB.test Yearly":   `{"Action":"propose","ID":"key-0001","Kind":"roll","Reason":"Yearly","Revision":"","Zone":"lab.test."}`,
		"key next key-0001 abc":               `{"Action":"next","ID":"key-0001","Kind":"","Reason":"","Revision":"abc","Zone":""}`,
		"key stop key-0001 abc Wrong":         `{"Action":"stop","ID":"key-0001","Kind":"","Reason":"Wrong","Revision":"abc","Zone":""}`,
		"key sign key-0001 lab.test":          "",
		"key turn key-0001 lab.test Whatever": "",
	} {
		raw, err := keyCall(strings.Fields(line))
		if want == "" && err == nil || want != "" && string(raw) != want {
			t.Errorf("%s: %s %v", line, raw, err)
		}
	}
}
