// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
)

// zoneServers answers for each address from its own records.
func zoneServers(t *testing.T, by map[string]*standin.Memory) {
	t.Helper()
	restore := provider.SetDNSDialer(func(ctx context.Context, _, addr string) (net.Conn, error) {
		zones := by[addr]
		if zones == nil {
			return nil, net.ErrClosed
		}
		here, there := net.Pipe()
		l := &conns{c: make(chan net.Conn, 1), done: make(chan struct{})}
		l.c <- there
		srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetReply(q)
			m.Authoritative = true
			for _, zone := range []string{"lab.test.", "2.0.192.in-addr.arpa."} {
				sets, _ := zones.List(zone)
				for _, s := range sets {
					if s.Name == strings.ToLower(q.Question[0].Name) && s.Type == dns.TypeToString[q.Question[0].Qtype] {
						for _, v := range s.Values {
							if rr, err := dns.NewRR(s.Name + " " + time0(s.TTL) + " IN " + s.Type + " " + v); err == nil {
								m.Answer = append(m.Answer, rr)
							}
						}
					}
				}
			}
			w.WriteMsg(m)
		})}
		go srv.ActivateAndServe()
		go func() { <-ctx.Done(); srv.Shutdown() }()
		return here, nil
	})
	t.Cleanup(restore)
}

func time0(ttl uint32) string { raw, _ := json.Marshal(ttl); return string(raw) }

func TestMoveBetweenProviders(t *testing.T) {
	b := newBench(t)
	soa := "ns.new.example. host.new.example. 1 7200 900 1209600 300"
	next := &standin.Memory{Zones: map[string][]standin.Set{
		"lab.test.":             {{Name: "lab.test.", Type: "SOA", TTL: 300, Values: []string{soa}}, {Name: "lab.test.", Type: "NS", TTL: 300, Values: []string{"ns.new.example."}}, {Name: "own.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.200"}}},
		"2.0.192.in-addr.arpa.": {{Name: "2.0.192.in-addr.arpa.", Type: "SOA", TTL: 300, Values: []string{soa}}},
	}}
	b.zones.Apply("lab.test.", nil, []standin.Set{
		{Name: "lab.test.", Type: "MX", TTL: 3600, Values: []string{"10 mail.lab.test.", "20 MAIL2.lab.test."}},
		{Name: "www.lab.test.", Type: "CNAME", TTL: 60, Values: []string{"plotter.lab.test."}},
		{Name: "txt.lab.test.", Type: "TXT", TTL: 60, Values: []string{`"v=spf1  -all"`}},
	})
	b.zones.Apply("2.0.192.in-addr.arpa.", nil, []standin.Set{{Name: "46.2.0.192.in-addr.arpa.", Type: "PTR", TTL: 20, Values: []string{"plotter.lab.test."}}})
	zoneServers(t, map[string]*standin.Memory{"192.0.2.10:5300": b.zones, "192.0.2.10:53": b.zones, "192.0.2.30:53": next})

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	cloud := &standin.Server{Provider: "google", Store: next, Zones: map[string]string{"new-forward": "lab.test.", "new-reverse": "2.0.192.in-addr.arpa."},
		Accounts: []standin.Account{{ID: "zonectl@project-1.example", Public: &key.PublicKey, Write: true}}}
	web := httptest.NewServer(cloud)
	defer web.Close()
	dir := t.TempDir()
	cred, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "zonectl@project-1.example", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "token_uri": "https://198.51.100.1/steal"})
	file := filepath.Join(dir, "google")
	os.WriteFile(file, cred, 0600)
	write := filepath.Join(dir, "google-write")
	os.WriteFile(write, cred, 0600)

	b.do("netops", "move", nil, 404, nil)
	b.Move = &provider.Move{Cloud: &provider.Cloud{Provider: "google", Account: "project-1", TokenURL: web.URL + "/signin/token", Forward: "new-forward", Reverse: "new-reverse", Endpoint: web.URL, CredentialFile: file}, Authority: "192.0.2.30:53"}
	if _, err := b.Move.Target(b.Provider); err != nil {
		t.Fatal(err)
	}
	var out moveReport
	b.do("developer", "move", nil, 200, &out)
	if out.Counts["missing"] != 5 || out.Counts["extra"] != 1 || out.Ready || out.Move != nil {
		t.Fatalf("%+v", out)
	}
	step := func(who, action, revision string, want int) string {
		t.Helper()
		var v any
		if want == 200 {
			v = &out
		}
		return b.do(who, "move", obj{"Action": action, "Revision": revision, "Reason": "Leave the old provider"}, want, v)
	}
	first := out.Revision
	step("developer", "propose", first, 403)
	step("netops", "propose", strings.Repeat("0", 64), 409)
	step("netops", "copy", first, 409)
	step("netops", "propose", first, 200)
	step("netops", "approve", first, 403)
	step("netops", "copy", first, 409) // no write grant yet
	b.Move.Lock, b.Move.UpdateKeyFile = filepath.Join(dir, "move.lock"), write
	if out := step("netops", "copy", first, 409); !strings.Contains(out, "not approved") {
		t.Fatal(out)
	}
	step("reviewer", "approve", first, 200)

	// The source changes after the approval. Nothing new is copied by itself.
	b.zones.Apply("lab.test.", nil, []standin.Set{{Name: "late.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.90"}}})
	if out := step("netops", "copy", first, 409); !strings.Contains(out, "late.lab.test. A") {
		t.Fatal(out)
	}
	b.do("netops", "move", nil, 200, &out)
	second := out.Revision
	step("netops", "propose", second, 200)
	step("reviewer", "approve", second, 200)

	// The third write arrives, but its reply is lost.
	writes := 0
	cloud.Set(func(s *standin.Server) { s.After = func(string) bool { writes++; return writes == 3 } })
	if out := step("netops", "copy", second, 409); !strings.Contains(out, "Repeat this step") {
		t.Fatal(out)
	}
	cloud.Set(func(s *standin.Server) { s.After = nil })
	step("netops", "copy", second, 200)
	if !out.Ready || out.Left != 0 || out.Move.State != "staged" || len(out.Answers) != 0 || out.Counts["same"] != 6 {
		t.Fatalf("%+v", out)
	}
	contains(t, out.Next, "It also has record sets that the current one lacks, so look at those first. Freeze changes")
	sets, _ := next.List("lab.test.")
	if n := len(sets); n != 8 { // three of its own and five copied
		t.Fatal(n, sets)
	}
	// A signed zone needs a step at its parent before anyone moves it.
	b.zones.Apply("lab.test.", nil, []standin.Set{{Name: "lab.test.", Type: "DNSKEY", TTL: 60, Values: []string{"257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="}}})
	b.do("netops", "move", nil, 200, &out)
	contains(t, out.Next, "Signed at the current provider: lab.test. If the parent zone has a DS record for that, remove it now")
	b.zones.Apply("lab.test.", []standin.Set{{Name: "lab.test.", Type: "DNSKEY"}}, nil)

	// After the cutover the old provider becomes the next one. A record that was
	// added since shows up as missing there, so going back would not lose it.
	next.Apply("lab.test.", nil, []standin.Set{{Name: "new.lab.test.", Type: "A", TTL: 60, Values: []string{"192.0.2.91"}}})
	back := *b.Server
	back.Move = &provider.Move{Cloud: b.Provider.Cloud, Authority: b.Provider.Authority}
	back.Provider.Cloud, back.Provider.Authority = b.Move.Cloud, b.Move.Authority
	was := b.Server
	b.Server = &back
	b.do("netops", "move", nil, 200, &out)
	var missing []string
	for _, r := range out.Rows {
		if r.State == "missing" {
			missing = append(missing, r.Name)
		}
	}
	slices.Sort(missing)
	if strings.Join(missing, " ") != "new.lab.test. own.lab.test." || out.Move != nil {
		t.Fatal(missing, out.Move)
	}
	b.Server = was

	// Withdrawing takes back only what was copied and is still unchanged.
	next.Apply("lab.test.", []standin.Set{{Name: "txt.lab.test.", Type: "TXT"}}, []standin.Set{{Name: "txt.lab.test.", Type: "TXT", TTL: 60, Values: []string{`"edited"`}}})
	step("netops", "withdraw", second, 200)
	contains(t, out.Next, "The withdrawal left these record sets at the new provider, because someone changed them after the copy: txt.lab.test. TXT. Decide there what becomes of them. Propose this move.")
	sets, _ = next.List("lab.test.")
	var left []string
	for _, s := range sets {
		left = append(left, s.Name+s.Type)
	}
	slices.Sort(left)
	if strings.Join(left, " ") != "lab.test.NS lab.test.SOA new.lab.test.A own.lab.test.A txt.lab.test.TXT" {
		t.Fatal(left)
	}
	if h := b.do("netops", "history", nil, 200, nil); strings.Count(h, `"move-approved"`) != 2 || strings.Contains(h, "PRIVATE KEY") {
		t.Fatal("wrong history")
	}
	next.Apply("lab.test.", []standin.Set{{Name: "txt.lab.test.", Type: "TXT"}}, nil)
	if b.do("netops", "move", nil, 200, &out); strings.Contains(out.Next, "The withdrawal left") {
		t.Fatal(out.Next)
	}
}
