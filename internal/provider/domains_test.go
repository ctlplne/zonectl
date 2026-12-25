// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"crypto"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// servers routes DNS connections to handlers by address, without any socket.
func servers(t *testing.T, list map[string]dns.HandlerFunc) {
	t.Helper()
	listeners := map[string]*memory{}
	for addr, h := range list {
		l := &memory{conns: make(chan net.Conn), done: make(chan struct{})}
		listeners[addr] = l
		started := make(chan struct{})
		srv := &dns.Server{Listener: l, Handler: h, NotifyStartedFunc: func() { close(started) }}
		go srv.ActivateAndServe()
		<-started
		t.Cleanup(func() { srv.Shutdown() })
	}
	old := dialDNS
	dialDNS = func(ctx context.Context, _, addr string) (net.Conn, error) {
		l := listeners[addr]
		if l == nil {
			return nil, errors.New("refused")
		}
		here, there := net.Pipe()
		select {
		case l.conns <- there:
			return here, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { dialDNS = old })
}

func TestDomainCheckReadsParentAndServers(t *testing.T) {
	const parent, child = "192.0.2.20:53", "192.0.2.21:53"
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "edge.test.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 10}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	private, err := key.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(until time.Time) *dns.RRSIG {
		sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "edge.test.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 10}, Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: "edge.test.",
			Inception: uint32(time.Now().Add(-48 * time.Hour).Unix()), Expiration: uint32(until.Unix())}
		if err := sig.Sign(private.(crypto.Signer), []dns.RR{key}); err != nil {
			t.Fatal(err)
		}
		return sig
	}
	ds := key.ToDS(dns.SHA256)
	ds.Hdr = dns.RR_Header{Name: "edge.test.", Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 10}
	signature := sign(time.Now().Add(240 * time.Hour))
	recursion := false
	lame := false
	servers(t, map[string]dns.HandlerFunc{
		parent: func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetReply(q)
			recursion = recursion || q.RecursionDesired
			if q.Question[0].Qtype == dns.TypeDS {
				m.Authoritative = true
				m.Answer = []dns.RR{ds}
			} else {
				m.Ns = []dns.RR{rr(t, "edge.test. 10 IN NS NS.edge.test."), rr(t, "edge.test. 10 IN NS ns.other.test.")}
				m.Extra = []dns.RR{rr(t, "ns.edge.test. 10 IN A 192.0.2.21"), rr(t, "stray.test. 10 IN A 192.0.2.66")}
			}
			w.WriteMsg(m)
		},
		child: func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg).SetReply(q)
			recursion = recursion || q.RecursionDesired
			if lame {
				m.Rcode = dns.RcodeRefused
				w.WriteMsg(m)
				return
			}
			m.Authoritative = true
			switch q.Question[0].Qtype {
			case dns.TypeSOA:
				m.Answer = []dns.RR{rr(t, "edge.test. 10 IN SOA ns.edge.test. admin.edge.test. 9 60 30 3600 10")}
			case dns.TypeNS:
				m.Answer = []dns.RR{rr(t, "edge.test. 10 IN NS ns.edge.test."), rr(t, "edge.test. 10 IN NS ns.other.test.")}
			case dns.TypeA:
				m.Answer = []dns.RR{rr(t, "ns.edge.test. 10 IN A 192.0.2.21")}
			case dns.TypeDNSKEY:
				m.Answer = []dns.RR{key, signature}
			}
			w.WriteMsg(m)
		},
	})
	watch := []DomainWatch{{Name: "edge.test.", Parents: []string{parent}, Servers: []string{child}}}
	if err := ValidateDomains(watch); err != nil {
		t.Fatal(err)
	}
	c := Config{Scope: ddi.Scope{Site: "bench", View: "internal"}}
	check := func() ddi.DomainCheck { return c.CheckDomains(t.Context(), watch)[0] }
	x := check()
	if !x.Complete() || len(ddi.ProblemsWith(nil, &x, time.Now())) != 1 || x.Servers[0].Serial != 9 || len(x.Servers[0].Linked) != 1 || x.Parents[0].Glue["ns.edge.test."][0] != "192.0.2.21" || len(x.Parents[0].Glue) != 1 {
		t.Fatalf("%+v %v", x, ddi.ProblemsWith(nil, &x, time.Now()))
	}
	if recursion {
		t.Fatal("asked a server to recurse")
	}
	signature = sign(time.Now().Add(-time.Hour))
	if x = check(); len(x.Servers[0].Matched) != 1 || len(x.Servers[0].Linked) != 0 {
		t.Fatal("an expired signature counts", x.Servers[0])
	}
	signature = sign(time.Now().Add(240 * time.Hour))
	other := *ds
	other.Digest = strings.Repeat("ab", 32)
	good := ds
	ds = &other
	if x = check(); len(x.Servers[0].Matched) != 0 {
		t.Fatal("a wrong digest matched", x.Servers[0])
	}
	ds = good
	lame = true
	if x = check(); x.Complete() || !strings.Contains(x.Servers[0].Problem, "REFUSED") {
		t.Fatal(x.Servers[0])
	}
	watch[0].Parents = []string{"192.0.2.77:53"}
	if x = check(); x.Parents[0].Problem == "" || x.Parents[0].Delegated {
		t.Fatal(x.Parents[0])
	}
	for _, bad := range []DomainWatch{{Name: "edge.test", Parents: []string{parent}, Servers: []string{child}}, {Name: "test.", Parents: []string{parent}, Servers: []string{child}},
		{Name: "edge.test.", Servers: []string{child}}, {Name: "edge.test.", Parents: []string{"ns.test:53"}, Servers: []string{child}},
		{Name: "edge.test.", Parents: []string{parent}, Servers: []string{child}, RDAP: "http://rdap.example/"}, {Name: "edge.test.", Parents: []string{parent}, Servers: []string{child}, RDAPCAFile: "/x"}} {
		if ValidateDomains([]DomainWatch{bad}) == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestRegistryRecord(t *testing.T) {
	body, asked := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Path
		w.Write([]byte(body))
	}))
	defer srv.Close()
	c := Config{Scope: ddi.Scope{Site: "bench", View: "internal"}}
	read := func() *ddi.RegistryView {
		return c.readRegistry(t.Context(), DomainWatch{Name: "edge.test.", RDAP: srv.URL + "/"})
	}
	body = `{"ldhName":"EDGE.TEST","status":["active"],"events":[{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"},{"eventAction":"expiration","eventDate":"2027-03-01T04:00:00Z"}],
 "nameservers":[{"ldhName":"NS.edge.test"}],"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","A Person"]]]},{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Registrar A"]]]}]}`
	if v := read(); v.Source.Problem != "" || v.Expires != "2027-03-01" || v.Registrar != "Registrar A" || !slices.Equal(v.Nameservers, []string{"ns.edge.test."}) || asked != "/domain/edge.test" {
		t.Fatalf("%+v %s", v, asked)
	}
	for _, bad := range []string{`{}`, `not json`, `{"ldhName":"other.test"}`, `{"ldhName":"edge.test"}`} {
		body = bad
		if v := read(); v.Source.Problem == "" {
			t.Error("accepted", bad)
		}
	}
}
