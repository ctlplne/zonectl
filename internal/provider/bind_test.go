// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestBINDSiteNeedsASeparateUpdateGrant(t *testing.T) {
	scope := ddi.Scope{Tenant: "lab", Site: "s1", Domain: "lab.test", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 1}
	c := Config{Scope: scope, BIND: &BIND{Transfer: "198.51.100.20:53", KeyFile: "/run/zc/view.key"}, Socket: "/run/kea.sock", Authority: "198.51.100.20:53", Resolver: "198.51.100.10:53"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	good := Grant{Scope: scope, API: "198.51.100.20:53", UpdateKeyFile: "/run/zc/update.key", Socket: "/run/writer.sock", Lock: "/run/lock", Exclusive: true}
	for _, mutate := range []func(*Grant){
		func(g *Grant) { g.UpdateKeyFile = "" },
		func(g *Grant) { g.UpdateKeyFile = "/run/zc/view.key" }, // the transfer key
		func(g *Grant) { g.API = "bind.lab.test:53" },
		func(g *Grant) { g.API = "" },
		func(g *Grant) { g.Exclusive = false },
		func(g *Grant) { g.Scope.View = "guest" },
	} {
		g := good
		mutate(&g)
		d := c
		if _, err := c.Writer(g); err == nil || d.Manage(g) == nil || d.BIND.managed {
			t.Fatal("unsafe BIND grant accepted", g)
		}
	}
	w, err := c.Writer(good)
	if err != nil || w.BIND.update == nil || c.BIND.update != nil || c.BIND.managed {
		t.Fatal("writer rights leaked into the observing site", err)
	}
	site := c
	if err := site.Manage(good); err != nil || !site.BIND.managed || site.BIND.update != nil || c.BIND.managed {
		t.Fatal("a managed site must not hold the update key", err)
	}
	if err := site.Publish(context.Background(), ddi.Assignment{Address: "192.0.2.50", Name: "printer-07.lab.test."}, false, ddi.PublishTTL); !errors.Is(err, ErrBINDGrant) {
		t.Fatal("observer sent an update", err)
	}
	pdns := Config{Scope: scope, API: "127.0.0.1:8082", KeyFile: "/run/key", Socket: "/run/kea.sock", Authority: "198.51.100.20:53", Resolver: "198.51.100.10:53"}
	good.API = "127.0.0.1:8083"
	if _, err := pdns.Writer(good); err == nil {
		t.Fatal("PowerDNS writer accepted a BIND update key")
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
	if (ddi.Snapshot{DNS: ddi.BIND9}).Managed() || !(ddi.Snapshot{DNS: ddi.BIND9, ZoneUpdates: true}).Managed() || c.DNSSystem() != ddi.BIND9 {
		t.Fatal("BIND snapshot can authorize a managed change")
	}
}

// memory hands connections to a DNS server without any socket.
type memory struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (m *memory) Accept() (net.Conn, error) {
	select {
	case c := <-m.conns:
		return c, nil
	case <-m.done:
		return nil, net.ErrClosed
	}
}
func (m *memory) Close() error   { m.once.Do(func() { close(m.done) }); return nil }
func (m *memory) Addr() net.Addr { return &net.TCPAddr{} }

const testServer = "192.0.2.10:5300"

// inMemory routes every DNS connection of the adapter to this server. dialled
// lists the networks the adapter asked for.
func inMemory(t *testing.T, srv *dns.Server) (dialled func() []string) {
	t.Helper()
	l := &memory{conns: make(chan net.Conn), done: make(chan struct{})}
	srv.Listener = l
	var mu sync.Mutex
	var networks []string
	old := dialDNS
	dialDNS = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != testServer {
			return nil, errors.New("refused")
		}
		mu.Lock()
		networks = append(networks, network)
		mu.Unlock()
		here, there := net.Pipe()
		select {
		case l.conns <- there:
			return here, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { dialDNS = old; srv.Shutdown() })
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(networks) }
}

// serve answers one AXFR with the supplied secret and returns the address.
func serve(t *testing.T, secret string, records []dns.RR) string {
	t.Helper()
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
	inMemory(t, &dns.Server{Handler: mux, TsigSecret: map[string]string{"internal-view.": secret}})
	return testServer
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
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Answer = []dns.RR{soa, rr(t, "printer-07.lab.test. 60 IN A 192.0.2.99"), soa}
		w.WriteMsg(m)
	})
	inMemory(t, &dns.Server{Handler: mux})
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	if _, _, err := (BIND{Transfer: testServer, KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil || err.Error() != "zone transfer signature rejected" {
		t.Fatal("unsigned zone accepted", err)
	}
}

// BIND 9.20 answers a bad key with NOTAUTH and a TSIG error record without a MAC.
func TestBINDTransferReportsRejectedKey(t *testing.T) {
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetRcode(q, dns.RcodeNotAuth)
		m.Extra = []dns.RR{&dns.TSIG{Hdr: dns.RR_Header{Name: "internal-view.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, Fudge: 300, OrigId: q.Id, Error: dns.RcodeBadSig}}
		raw, err := m.Pack()
		if err == nil {
			w.Write(raw)
		}
	})
	inMemory(t, &dns.Server{Handler: mux})
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	if _, _, err := (BIND{Transfer: testServer, KeyFile: key}).transfer(context.Background(), "lab.test."); err == nil || err.Error() != "zone transfer signature rejected" {
		t.Fatal("rejected key reported as something else", err)
	}
}

func TestBINDAuthorityLookupStaysSignedOverTCP(t *testing.T) {
	var unsigned atomic.Bool
	var queries atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		if q.IsTsig() == nil || w.TsigStatus() != nil {
			m.Rcode = dns.RcodeRefused
			w.WriteMsg(m)
			return
		}
		if queries.Add(1) == 1 { // the first query goes out over UDP
			m.Truncated = true
		} else {
			m.Answer = []dns.RR{rr(t, "printer-07.lab.test. 60 IN A 192.0.2.50")}
		}
		if !unsigned.Load() {
			m.SetTsig("internal-view.", dns.HmacSHA256, 300, int64(q.IsTsig().TimeSigned))
		}
		w.WriteMsg(m)
	})
	dialled := inMemory(t, &dns.Server{Handler: handler, TsigSecret: map[string]string{"internal-view.": testSecret}})
	key := writeKey(t, "key \"internal-view\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	c := Config{BIND: &BIND{Transfer: testServer, KeyFile: key}, Authority: testServer}
	a := c.Lookup(context.Background(), true, "printer-07.lab.test.", dns.TypeA)
	if a.Source.Problem != "" || len(a.Values) != 1 || a.Values[0] != "192.0.2.50" {
		t.Fatal("signed TCP retry failed", a)
	}
	if got := dialled(); !slices.Equal(got, []string{"udp", "tcp"}) {
		t.Fatal("expected a retry over TCP", got)
	}
	unsigned.Store(true)
	if a = c.Lookup(context.Background(), true, "printer-07.lab.test.", dns.TypeA); a.Source.Problem == "" || len(a.Values) != 0 {
		t.Fatal("unsigned authority answer accepted", a)
	}
}

// The update key may select another view. Its zone has the same name, so BIND
// would accept every update there.
func TestBINDUpdateNeedsTheSameCopy(t *testing.T) {
	var updates atomic.Int32
	var behind atomic.Int32 // how many more times the copy that zonectl reads is old
	var late atomic.Bool
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if q.IsTsig() == nil || w.TsigStatus() != nil {
			return
		}
		key := q.IsTsig().Hdr.Name
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		serial := "7"
		switch {
		case late.Load():
			m.Rcode = dns.RcodeNotAuth
			sign := &dns.TSIG{Hdr: dns.RR_Header{Name: key, Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, Fudge: 300, OrigId: q.Id, Error: dns.RcodeBadTime}
			m.Extra = []dns.RR{sign}
			raw, _ := m.Pack()
			w.Write(raw)
			return
		case q.Opcode == dns.OpcodeUpdate:
			updates.Add(1)
		case key == "guest.", key == "reader." && behind.Add(-1) >= 0:
			serial = "5"
		}
		if q.Opcode == dns.OpcodeQuery {
			m.Answer = []dns.RR{rr(t, "lab.test. 60 IN SOA ns.lab.test. host.lab.test. "+serial+" 1 2 3 4")}
		}
		m.SetTsig(key, dns.HmacSHA256, 300, int64(q.IsTsig().TimeSigned))
		w.WriteMsg(m)
	})
	inMemory(t, &dns.Server{Handler: handler, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, TsigSecret: map[string]string{"reader.": testSecret, "update.": testSecret, "guest.": testSecret}})
	key := func(name string) string {
		return writeKey(t, `key "`+name+`" { algorithm hmac-sha256; secret "`+testSecret+`"; };`)
	}
	b := BIND{Transfer: testServer, KeyFile: key("reader"), update: &bindUpdate{testServer, key("guest")}}
	publish := func() error {
		return b.publish(t.Context(), "lab.test.", "printer-07.lab.test.", "A", "192.0.2.50", 20, false)
	}
	short, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	if err := b.publish(short, "lab.test.", "printer-07.lab.test.", "A", "192.0.2.50", 20, false); err == nil || !strings.Contains(err.Error(), "reaches another copy of lab.test.") || updates.Load() != 0 {
		t.Fatal("published in another view", err, updates.Load())
	}
	// A secondary server catches up in a moment.
	b.update.keyFile = key("update")
	behind.Store(2)
	if err := publish(); err != nil || updates.Load() != 1 {
		t.Fatal(err, updates.Load())
	}
	late.Store(true)
	if err := publish(); err == nil || !strings.Contains(err.Error(), "Correct the clock") {
		t.Fatal(err)
	}
}

// Real BIND behaviour is covered in lab/bind-managed. This checks our messages.
func TestBINDUpdateMessages(t *testing.T) {
	var got atomic.Pointer[dns.Msg]
	var rcode atomic.Int32
	var silent atomic.Bool
	srv := &dns.Server{TsigSecret: map[string]string{"update.": testSecret}, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if w.TsigStatus() != nil || q.IsTsig() == nil {
			return
		}
		got.Store(q)
		if silent.Load() {
			w.Close()
			return
		}
		m := new(dns.Msg).SetRcode(q, int(rcode.Load()))
		m.SetTsig("update.", dns.HmacSHA256, 300, int64(q.IsTsig().TimeSigned))
		w.WriteMsg(m)
	})}
	inMemory(t, srv)
	key := writeKey(t, "key \"update\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	b := BIND{update: &bindUpdate{testServer, key}}
	ctx := context.Background()
	if err := b.publish(ctx, "lab.test.", "printer-07.lab.test.", "A", "192.0.2.50", 20, false); err != nil {
		t.Fatal(err)
	}
	m := got.Load()
	if m.Opcode != dns.OpcodeUpdate || m.Question[0].Name != "lab.test." || len(m.Answer) != 1 || len(m.Ns) != 1 {
		t.Fatal("unexpected publication", m)
	}
	if h := m.Answer[0].Header(); h.Class != dns.ClassNONE || h.Rrtype != dns.TypeANY || h.Name != "printer-07.lab.test." {
		t.Fatal("publication does not require an unused name", m)
	}
	if a, ok := m.Ns[0].(*dns.A); !ok || a.A.String() != "192.0.2.50" || a.Hdr.Ttl != 20 || a.Hdr.Class != dns.ClassINET {
		t.Fatal("unexpected added record", m)
	}
	// Beside the other address type, the update still names what must be absent.
	if err := b.publish(ctx, "lab.test.", "printer-07.lab.test.", "AAAA", "2001:db8:7::50", 20, true); err != nil {
		t.Fatal(err)
	}
	m = got.Load()
	if len(m.Answer) != 2 || m.Answer[0].Header().Class != dns.ClassNONE || m.Answer[0].Header().Rrtype != dns.TypeAAAA || m.Answer[1].Header().Class != dns.ClassNONE || m.Answer[1].Header().Rrtype != dns.TypeCNAME {
		t.Fatal("a sibling publication lost its conditions", m)
	}
	r := ddi.Removal{Before: ddi.Record{Zone: "lab.test.", Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.50", "192.0.2.89"}}, Remove: "192.0.2.50", After: []string{"192.0.2.89"}}
	if err := b.withdraw(ctx, r); err != nil {
		t.Fatal(err)
	}
	m = got.Load()
	if len(m.Answer) != 2 || len(m.Ns) != 1 || m.Ns[0].Header().Class != dns.ClassNONE || m.Ns[0].(*dns.A).A.String() != "192.0.2.50" {
		t.Fatal("withdrawal must name the whole set and remove one value", m)
	}
	for _, x := range m.Answer {
		if x.Header().Class != dns.ClassINET || x.Header().Ttl != 0 || x.Header().Rrtype != dns.TypeA {
			t.Fatal("withdrawal prerequisite is not value dependent", m)
		}
	}
	for code, want := range map[int]error{dns.RcodeYXDomain: ErrPrerequisite, dns.RcodeNXRrset: ErrPrerequisite} {
		rcode.Store(int32(code))
		if err := b.withdraw(ctx, r); !errors.Is(err, want) {
			t.Fatal(code, err)
		}
	}
	rcode.Store(dns.RcodeRefused)
	if err := b.withdraw(ctx, r); err == nil || err.Error() != "update refused. BIND 9 answered REFUSED" {
		t.Fatal(err)
	}
	rcode.Store(0)
	silent.Store(true)
	if err := b.withdraw(ctx, r); err == nil || errors.Is(err, ErrPrerequisite) {
		t.Fatal("a lost response must stay uncertain", err)
	}
	if err := (BIND{}).withdraw(ctx, r); !errors.Is(err, ErrBINDGrant) {
		t.Fatal("sent without a grant", err)
	}
	r.Before.Type = "TXT"
	if err := b.withdraw(ctx, r); err == nil {
		t.Fatal("removed an unsupported type")
	}
}
