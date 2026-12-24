package provider

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Synthetic test-only key. Never used outside this test.
const testSecret = "dGVzdC1vbmx5LXN5bnRoZXRpYy1rZXktMDAwMDAwMDA="

func writeKey(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "view.key")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBINDKeyFile(t *testing.T) {
	good := "key \"internal-view\" {\n\talgorithm hmac-sha256;\n\tsecret \"" + testSecret + "\";\n};\n"
	k, err := BIND{KeyFile: writeKey(t, good)}.readKey()
	if err != nil || k.name != "internal-view." || k.algorithm != dns.HmacSHA256 {
		t.Fatal("tsig-keygen key not accepted", err)
	}
	for _, bad := range []string{
		"",
		strings.Replace(good, "hmac-sha256", "hmac-md5", 1),
		good + good,
		strings.Replace(good, testSecret, "not base64!", 1),
		"options { directory \"/\"; };",
	} {
		if _, err := (BIND{KeyFile: writeKey(t, bad)}).readKey(); err == nil {
			t.Fatalf("accepted bad key %q", bad)
		}
	}
	if _, err := (BIND{KeyFile: "/nonexistent/zonectl.key"}).readKey(); err == nil {
		t.Fatal("missing key accepted")
	}
}

func TestBINDGroupPreservesUnknownAndShared(t *testing.T) {
	soa := "lab.test. 300 IN SOA ns1.lab.test. hostmaster.lab.test. 7 3600 600 86400 60"
	rrs := []dns.RR{
		rr(t, soa),
		rr(t, "lab.test. 300 IN NS ns1.lab.test."),
		rr(t, "printer-07.lab.test. 60 IN A 192.0.2.50"),
		rr(t, "shared.lab.test. 120 IN A 192.0.2.60"),
		rr(t, "shared.lab.test. 90 IN A 192.0.2.61"),
		rr(t, "Mixed.Lab.Test. 60 IN TXT \"keep this\""),
		rr(t, "opaque.lab.test. 60 IN TYPE65280 \\# 3 010203"),
		rr(t, soa),
	}
	recs, serial, err := group("lab.test.", rrs)
	if err != nil || serial != 7 || len(recs) != 6 {
		t.Fatal("unexpected grouping", err, serial, len(recs))
	}
	by := map[string]ddi.Record{}
	for _, r := range recs {
		by[r.Name+" "+r.Type] = r
	}
	if s := by["shared.lab.test. A"]; len(s.Values) != 2 || s.TTL != 90 || !s.ManagedType {
		t.Fatal("shared A values not preserved", s)
	}
	if x := by["mixed.lab.test. TXT"]; len(x.Values) != 1 || x.Values[0] != "\"keep this\"" || x.ManagedType {
		t.Fatal("TXT not preserved as unmanaged", x)
	}
	if o := by["opaque.lab.test. TYPE65280"]; len(o.Values) != 1 || o.Values[0] != "\\# 3 010203" || o.ManagedType {
		t.Fatal("unknown type not preserved in RFC 3597 form", o)
	}
	other := rr(t, "lab.test. 300 IN SOA ns1.lab.test. hostmaster.lab.test. 8 3600 600 86400 60")
	for name, bad := range map[string][]dns.RR{
		"serial changed during transfer": {rrs[0], rrs[2], other},
		"out of zone":                    {rrs[0], rr(t, "printer.example. 60 IN A 192.0.2.9"), rrs[0]},
		"no leading SOA":                 {rrs[2], rrs[0]},
		"inner SOA":                      {rrs[0], rrs[2], rrs[0], rrs[3], rrs[0]},
	} {
		if _, _, err := group("lab.test.", bad); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestBINDSiteIsReadOnly(t *testing.T) {
	scope := ddi.Scope{Tenant: "lab", Site: "s1", Domain: "lab.test", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 1}
	c := Config{Scope: scope, BIND: &BIND{Transfer: "198.51.100.20:53", KeyFile: "/run/zc/view.key"}, Socket: "/run/kea.sock", Authority: "198.51.100.20:53", Resolver: "198.51.100.10:53"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Writer(Grant{Scope: scope, API: "127.0.0.1:8081", Socket: "/run/kea.sock", Lock: "/run/lock", Exclusive: true}); !errors.Is(err, ErrReadOnlyBIND) {
		t.Fatal("BIND write grant accepted")
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.API = "127.0.0.1:8081" },
		func(c *Config) { c.KeyFile = "/run/pdns.key" },
		func(c *Config) { c.Secondary = "198.51.100.21:53" },
		func(c *Config) { c.BIND.Transfer = "bind.lab.test:53" },
		func(c *Config) { c.BIND.KeyFile = "view.key" },
	} {
		d := c
		b := *c.BIND
		d.BIND = &b
		mutate(&d)
		if d.Validate() == nil {
			t.Fatal("accepted mixed or relative BIND profile")
		}
	}
	if (ddi.Snapshot{DNS: ddi.BIND9}).Managed() || c.DNSSystem() != ddi.BIND9 {
		t.Fatal("BIND snapshot can authorize a managed change")
	}
}

// serve answers one AXFR with the supplied secret and returns the address.
func serve(t *testing.T, secret string, records []dns.RR) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		if q.IsTsig() == nil || w.TsigStatus() != nil {
			m.Rcode = dns.RcodeRefused
			w.WriteMsg(m)
			return
		}
		ch := make(chan *dns.Envelope)
		tr := new(dns.Transfer)
		go func() {
			ch <- &dns.Envelope{RR: records[:2]}
			ch <- &dns.Envelope{RR: records[2:]}
			close(ch)
		}()
		tr.Out(w, q, ch)
	})
	srv := &dns.Server{Listener: l, Handler: mux, TsigSecret: map[string]string{"internal-view.": secret}}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return l.Addr().String()
}

func TestBINDTransferRequiresValidSignature(t *testing.T) {
	soa := rr(t, "lab.test. 300 IN SOA ns1.lab.test. hostmaster.lab.test. 9 3600 600 86400 60")
	records := []dns.RR{soa, rr(t, "lab.test. 300 IN NS ns1.lab.test."), rr(t, "printer-07.lab.test. 60 IN A 192.0.2.50"), soa}
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	addr := serve(t, testSecret, records)
	recs, serial, err := BIND{Transfer: addr, KeyFile: key}.transfer(context.Background(), "lab.test.")
	if err != nil || serial != 9 || len(recs) != 3 {
		t.Fatal("signed multi-message transfer failed", err)
	}
	wrong := "b3RoZXItc3ludGhldGljLXRlc3Qta2V5LTExMTExMTE="
	bad := serve(t, wrong, records)
	if _, _, err := (BIND{Transfer: bad, KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil {
		t.Fatal("transfer accepted with a different key")
	}
	if _, _, err := (BIND{Transfer: "127.0.0.1:1", KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil || err.Error() != "BIND 9 unavailable" {
		t.Fatal("unreachable server not reported", err)
	}
}

func TestBINDTransferRejectsUnsignedZone(t *testing.T) {
	soa := rr(t, "lab.test. 300 IN SOA ns1.lab.test. hostmaster.lab.test. 9 3600 600 86400 60")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{soa, rr(t, "printer-07.lab.test. 60 IN A 192.0.2.99"), soa}
		w.WriteMsg(m)
	})
	srv := &dns.Server{Listener: l, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	if _, _, err := (BIND{Transfer: l.Addr().String(), KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil || err.Error() != "zone transfer signature rejected" {
		t.Fatal("unsigned zone accepted", err)
	}
}

// BIND 9.20 answers a bad key with NOTAUTH and a TSIG error record without a MAC.
func TestBINDTransferReportsRejectedKey(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetRcode(q, dns.RcodeNotAuth)
		m.Extra = []dns.RR{&dns.TSIG{Hdr: dns.RR_Header{Name: "internal-view.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, Fudge: 300, OrigId: q.Id, Error: dns.RcodeBadSig}}
		raw, err := m.Pack()
		if err == nil {
			w.Write(raw)
		}
	})
	srv := &dns.Server{Listener: l, Handler: mux}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	if _, _, err := (BIND{Transfer: l.Addr().String(), KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil || err.Error() != "zone transfer signature rejected" {
		t.Fatal("rejected key reported as something else", err)
	}
}

func TestBINDAuthorityLookupStaysSignedOverTCP(t *testing.T) {
	var l net.Listener
	var pc net.PacketConn
	for try := 0; pc == nil; try++ {
		var err error
		if l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if pc, err = net.ListenPacket("udp", l.Addr().String()); err != nil {
			pc = nil
			l.Close()
			if try > 20 {
				t.Fatal("no matching TCP and UDP port")
			}
		}
	}
	var unsigned atomic.Bool
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		if q.IsTsig() == nil || w.TsigStatus() != nil {
			m.Rcode = dns.RcodeRefused
			w.WriteMsg(m)
			return
		}
		if w.RemoteAddr().Network() == "udp" {
			m.Truncated = true
		} else {
			m.Answer = []dns.RR{rr(t, "printer-07.lab.test. 60 IN A 192.0.2.50")}
		}
		if !unsigned.Load() {
			m.SetTsig("internal-view.", dns.HmacSHA256, 300, int64(q.IsTsig().TimeSigned))
		}
		w.WriteMsg(m)
	})
	secrets := map[string]string{"internal-view.": testSecret}
	for _, srv := range []*dns.Server{{Listener: l, Handler: handler, TsigSecret: secrets}, {PacketConn: pc, Handler: handler, TsigSecret: secrets}} {
		go srv.ActivateAndServe()
		t.Cleanup(func() { srv.Shutdown() })
	}
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	c := Config{BIND: &BIND{Transfer: l.Addr().String(), KeyFile: key}, Authority: l.Addr().String()}
	a := c.Lookup(context.Background(), true, "printer-07.lab.test.", dns.TypeA)
	if a.Source.Problem != "" || len(a.Values) != 1 || a.Values[0] != "192.0.2.50" {
		t.Fatal("signed TCP retry failed", a)
	}
	unsigned.Store(true)
	if a = c.Lookup(context.Background(), true, "printer-07.lab.test.", dns.TypeA); a.Source.Problem == "" || len(a.Values) != 0 {
		t.Fatal("unsigned authority answer accepted", a)
	}
}
