// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func was(ttl uint32, values ...string) *ddi.SetState { return &ddi.SetState{TTL: ttl, Values: values} }

func recordSet(name, typ string, before, after *ddi.SetState) ddi.SetChange {
	return ddi.SetChange{Zone: "lab.test.", Name: name, Type: typ, Before: before, After: after}
}

// An alias becomes an address, one set grows and one is new. Every provider
// must do all of it or, if someone else was faster, nothing.
func TestCloudChangesSetsTogether(t *testing.T) {
	ctx := context.Background()
	list := []ddi.SetChange{
		recordSet("www.lab.test.", "CNAME", was(300, "plotter.lab.test."), nil),
		recordSet("www.lab.test.", "A", nil, was(60, "192.0.2.80")),
		recordSet("shared.lab.test.", "A", was(20, "192.0.2.50", "192.0.2.89"), was(20, "192.0.2.50", "192.0.2.89", "192.0.2.90")),
		recordSet("lab.test.", "MX", nil, was(300, "10 mail.example.")),
	}
	for _, name := range []string{"route53", "google"} {
		c := newCloud(t, name, false)
		w, err := c.site.Writer(c.grant)
		if err != nil {
			t.Fatal(err)
		}
		if !w.Public() {
			t.Error(name, "is a public zone")
		}
		// Someone else edits the last set at the same moment.
		c.srv.Set(func(s *standin.Server) {
			s.Before = func(string) error {
				s.Before = nil
				return c.store.Apply("lab.test.", nil, []standin.Set{{Name: "lab.test.", Type: "MX", TTL: 300, Values: []string{"5 other.example."}}})
			}
		})
		if err := w.ChangeSets(ctx, list); !errors.Is(err, ErrPrerequisite) {
			t.Fatal(name, err)
		}
		now, err := c.site.RecordZones(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if left, err := ddi.Remaining(list[:3], now); err != nil || len(left) != 3 {
			t.Fatal(name, "a part of a refused change was written", err, left)
		}
		c.store.Apply("lab.test.", []standin.Set{{Name: "lab.test.", Type: "MX"}}, nil)
		if err := w.ChangeSets(ctx, list); err != nil {
			t.Fatal(name, err)
		}
		if now, err = c.site.RecordZones(ctx); err != nil {
			t.Fatal(err)
		}
		if left, err := ddi.Remaining(list, now); err != nil || len(left) != 0 {
			t.Fatal(name, err, left)
		}
		// Taking it back restores the zone.
		if err := w.ChangeSets(ctx, ddi.Reverse(list)); err != nil {
			t.Fatal(name, err)
		}
		if now, err = c.site.RecordZones(ctx); err != nil {
			t.Fatal(err)
		}
		if left, err := ddi.Remaining(list, now); err != nil || len(left) != len(list) {
			t.Fatal(name, err, left)
		}
		var no Refusal
		if err := w.ChangeSets(ctx, []ddi.SetChange{recordSet(`office\032printer._ipp._tcp.lab.test.`, "TXT", nil, was(60, `"x"`))}); !errors.As(err, &no) {
			t.Error(name, err)
		}
	}
	// Azure writes one set after the other, and only addresses here.
	c := newCloud(t, "azure", false)
	w, err := c.site.Writer(c.grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ChangeSets(ctx, []ddi.SetChange{list[2], recordSet("plotter.lab.test.", "A", was(300, "192.0.2.46"), nil), recordSet("new.lab.test.", "A", nil, was(60, "192.0.2.7"))}); err != nil {
		t.Fatal(err)
	}
	sets, _ := c.store.List("lab.test.")
	if i := slices.IndexFunc(sets, func(s standin.Set) bool { return s.Name == "shared.lab.test." }); len(sets[i].Values) != 3 || slices.ContainsFunc(sets, func(s standin.Set) bool { return s.Name == "plotter.lab.test." }) {
		t.Error(sets)
	}
	if err := w.ChangeSets(ctx, list); err == nil {
		t.Error("Azure accepted a type that the adapter does not write")
	}
	for _, bad := range [][]ddi.SetChange{{recordSet("www.other.test.", "A", nil, was(60, "192.0.2.7"))}, {recordSet("x.lab.test.", "A", nil, nil)}, {list[1], {Zone: "2.0.192.in-addr.arpa.", Name: "7.2.0.192.in-addr.arpa.", Type: "PTR", After: was(60, "x.lab.test.")}}} {
		if err := w.ChangeSets(ctx, bad); err == nil {
			t.Error("accepted", bad)
		}
	}
}

// Others may have written a value in another spelling. zonectl compares what it
// means, and a provider can insist on the very same text.
func TestCloudSetsInAnotherSpelling(t *testing.T) {
	ctx := context.Background()
	for _, name := range cloudProviders[:3] {
		c := newCloud(t, name, false)
		w, err := c.site.Writer(c.grant)
		if err != nil {
			t.Fatal(err)
		}
		const reverse = "2.0.192.in-addr.arpa."
		stored := []standin.Set{{Name: "Shared.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.89", "192.0.2.50"}}}
		change := []ddi.SetChange{recordSet("shared.lab.test.", "A", was(20, "192.0.2.50", "192.0.2.89"), was(20, "192.0.2.50"))}
		if name != "azure" { // zonectl writes only addresses there.
			stored = append(stored, standin.Set{Name: "lab.test.", Type: "MX", TTL: 300, Values: []string{"20 Mail2.Example.COM.", "10 Mail.Example.COM."}},
				standin.Set{Name: "six.lab.test.", Type: "AAAA", TTL: 60, Values: []string{"2001:DB8:0:0::7"}})
			change = append(change, recordSet("lab.test.", "MX", was(300, "10 mail.example.com.", "20 mail2.example.com."), was(300, "10 mail.example.com.")),
				recordSet("six.lab.test.", "AAAA", was(60, "2001:db8::7"), nil))
		}
		c.store.Apply("lab.test.", []standin.Set{{Name: "shared.lab.test.", Type: "A"}}, stored)
		c.store.Apply(reverse, nil, []standin.Set{{Name: "50." + reverse, Type: "PTR", TTL: 20, Values: []string{"Printer-07.LAB.test."}}})
		if err := w.ChangeSets(ctx, change); err != nil {
			t.Fatal(name, err)
		}
		now, err := c.site.RecordZones(ctx)
		if err != nil {
			t.Fatal(name, err)
		}
		if left, err := ddi.Remaining(change, now); err != nil || len(left) != 0 {
			t.Fatal(name, err, left)
		}
		back, err := c.site.ReadZone(ctx, reverse)
		if err != nil {
			t.Fatal(name, err)
		}
		set := find(back, "50."+reverse, "PTR")
		if err := w.Withdraw(ctx, ddi.Removal{Before: set, Remove: "printer-07.lab.test."}); err != nil {
			t.Fatal(name, err)
		}
		if back, err = c.site.ReadZone(ctx, reverse); err != nil || find(back, "50."+reverse, "PTR").Name != "" {
			t.Fatal(name, "the record is still there", err)
		}
		// Another value in between is another set, however it is spelled.
		c.store.Apply("lab.test.", []standin.Set{{Name: "shared.lab.test.", Type: "A"}}, []standin.Set{{Name: "shared.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.51"}}})
		if err := w.ChangeSets(ctx, []ddi.SetChange{recordSet("shared.lab.test.", "A", was(20, "192.0.2.50"), nil)}); !errors.Is(err, ErrPrerequisite) {
			t.Fatal(name, err)
		}
	}
}

func TestBINDChangesSetsTogether(t *testing.T) {
	var got atomic.Pointer[dns.Msg]
	inMemory(t, &dns.Server{TsigSecret: map[string]string{"update.": testSecret}, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		got.Store(q)
		m := new(dns.Msg).SetReply(q)
		m.SetTsig("update.", dns.HmacSHA256, 300, int64(q.IsTsig().TimeSigned))
		w.WriteMsg(m)
	})})
	key := writeKey(t, "key \"update\" { algorithm hmac-sha256; secret \""+testSecret+"\"; };")
	b := BIND{update: &bindUpdate{testServer, key}}
	list := []ddi.SetChange{recordSet("www.lab.test.", "CNAME", was(300, "plotter.lab.test."), nil), recordSet("www.lab.test.", "A", nil, was(60, "192.0.2.80", "192.0.2.81")), recordSet("odd.lab.test.", "TYPE65280", nil, was(60, `\# 4 0a0000ff`))}
	if err := b.changeSets(t.Context(), "lab.test.", list); err != nil {
		t.Fatal(err)
	}
	m := got.Load()
	// The condition holds the whole earlier state. Removals come before additions.
	if len(m.Answer) != 3 || m.Answer[0].Header().Class != dns.ClassINET || m.Answer[0].(*dns.CNAME).Target != "plotter.lab.test." || m.Answer[1].Header().Class != dns.ClassNONE || m.Answer[1].Header().Rrtype != dns.TypeA || m.Answer[2].Header().Rrtype != 65280 {
		t.Fatal(m)
	}
	if len(m.Ns) != 4 || m.Ns[0].Header().Class != dns.ClassANY || m.Ns[0].Header().Rrtype != dns.TypeCNAME || m.Ns[1].Header().Class != dns.ClassINET || m.Ns[1].Header().Ttl != 60 || m.Ns[3].Header().Rrtype != 65280 {
		t.Fatal(m)
	}
}

func TestPowerDNSChangesSetsTogether(t *testing.T) {
	var sent atomic.Pointer[string]
	refuse := atomic.Bool{}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			raw, _ := io.ReadAll(r.Body)
			text := string(raw)
			sent.Store(&text)
			if refuse.Load() {
				w.WriteHeader(422)
				io.WriteString(w, `{"error":"RRset x.lab.test. IN CNAME: Conflicts with pre-existing RRset"}`)
				return
			}
			w.WriteHeader(204)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"name": "lab.test.", "rrsets": []any{
			map[string]any{"name": "lab.test.", "type": "SOA", "ttl": 60, "records": []any{map[string]any{"content": "a. b. 1 2 3 4 5"}}},
			map[string]any{"name": "www.lab.test.", "type": "CNAME", "ttl": 300, "records": []any{map[string]any{"content": "Plotter.lab.test."}}},
			map[string]any{"name": `Office-Printer._ipp._tcp.lab.test.`, "type": "TXT", "ttl": 60, "records": []any{map[string]any{"content": `"a"`}}},
		}})
	}))
	t.Cleanup(web.Close)
	c := newCloud(t, "route53", false).site
	c.Cloud, c.API, c.KeyFile = nil, strings.TrimPrefix(web.URL, "http://"), keep(t, "key", "synthetic")
	list := []ddi.SetChange{recordSet("www.lab.test.", "A", nil, was(60, "192.0.2.80")), recordSet("www.lab.test.", "CNAME", was(300, "plotter.lab.test."), nil),
		recordSet(`office-printer._ipp._tcp.lab.test.`, "TXT", was(60, `"a"`), was(60, `"b"`))}
	if err := c.ChangeSets(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	if body := *sent.Load(); strings.Index(body, `"DELETE"`) > strings.Index(body, `"REPLACE"`) || !strings.Contains(body, `office-printer`) {
		t.Fatal(body)
	}
	var no Refusal
	odd := recordSet(`office\032printer._ipp._tcp.lab.test.`, "TXT", nil, was(60, `"a"`))
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{odd}); !errors.As(err, &no) {
		t.Fatal("sent a name that PowerDNS refuses", err)
	}
	refuse.Store(true)
	if err := c.ChangeSets(t.Context(), list); !errors.As(err, &no) || !strings.Contains(no.Reason, "Conflicts with pre-existing RRset") {
		t.Fatal(err)
	}
	refuse.Store(false)
	list[1].Before = was(300, "someone.else.test.")
	sent.Store(nil)
	if err := c.ChangeSets(t.Context(), list); !errors.Is(err, ErrPrerequisite) || sent.Load() != nil {
		t.Fatal("wrote over another state", err)
	}
	if c.Public() || !c.WritesRecord("TYPE65280") || c.WritesRecord("ADDRESS") {
		t.Error("wrong properties of a PowerDNS site")
	}
}

func TestSeenAnswers(t *testing.T) {
	answer := func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = !q.RecursionDesired
		left := func(cached string) string { // a cache counts down, an authority does not
			if m.Authoritative {
				return "60"
			}
			return cached
		}
		soa := rr(t, "lab.test. 300 IN SOA ns.lab.test. host.lab.test. 9 3600 600 86400 60")
		switch q.Question[0].Name {
		case "new.lab.test.":
			m.Answer = []dns.RR{rr(t, "NEW.lab.test. "+left("50")+" IN MX 10 Mail.lab.test."), rr(t, "new.lab.test. "+left("50")+" IN MX 5 a.lab.test.")}
		case "old.lab.test.":
			m.Answer = []dns.RR{rr(t, "old.lab.test. "+left("17")+" IN A 192.0.2.1")}
		case "strange.lab.test.":
			m.Answer = []dns.RR{rr(t, "strange.lab.test. 17 IN A 192.0.2.99")}
		case "child.lab.test.":
			m.Authoritative = false
			m.Ns = []dns.RR{rr(t, "child.lab.test. 60 IN NS ns.child.lab.test.")}
		case "ns.child.lab.test.":
			if m.Authoritative = false; q.RecursionDesired {
				m.Answer = []dns.RR{rr(t, "ns.child.lab.test. 60 IN A 192.0.2.13")}
				break
			}
			m.Ns = []dns.RR{rr(t, "child.lab.test. 60 IN NS ns.child.lab.test.")}
			m.Extra = []dns.RR{rr(t, "ns.child.lab.test. 60 IN A 192.0.2.13")}
		case "broken.lab.test.":
			m.Rcode = dns.RcodeServerFailure
		case `office\ printer._ipp._tcp.lab.test.`: // the same name, as it leaves the wire
			m.Answer = []dns.RR{rr(t, `Office\ Printer._ipp._tcp.lab.test. 60 IN SRV 0 0 631 a.lab.test.`)}
		case "slow.lab.test.":
			m.Answer = []dns.RR{rr(t, "slow.lab.test. 3600 IN A 192.0.2.1")}
		case "odd.lab.test.":
			m.Answer = []dns.RR{rr(t, `odd.lab.test. 60 IN TYPE65280 \# 2 ABCD`)}
		default:
			m.Rcode, m.Ns = dns.RcodeNameError, []dns.RR{soa}
		}
		w.WriteMsg(m)
	}
	c := Config{Authority: "192.0.2.10:53", Resolver: "192.0.2.11:53"}
	servers(t, map[string]dns.HandlerFunc{c.Authority: answer, c.Resolver: answer})
	list := []ddi.SetChange{
		recordSet("new.lab.test.", "MX", nil, was(60, "10 mail.lab.test.", "5 a.lab.test.")), recordSet("old.lab.test.", "A", was(60, "192.0.2.1"), was(60, "192.0.2.2")),
		recordSet(`office\032printer._ipp._tcp.lab.test.`, "SRV", nil, was(60, "0 0 631 a.lab.test.")), recordSet("slow.lab.test.", "A", was(3600, "192.0.2.1"), was(60, "192.0.2.1")),
		recordSet("strange.lab.test.", "A", was(60, "192.0.2.1"), was(60, "192.0.2.2")), recordSet("child.lab.test.", "NS", nil, was(60, "ns.child.lab.test.")),
		recordSet("ns.child.lab.test.", "A", nil, was(60, "192.0.2.13")),
		recordSet("broken.lab.test.", "A", nil, was(60, "192.0.2.2")), recordSet("odd.lab.test.", "TYPE65280", nil, was(60, `\# 2 abcd`)),
		recordSet("gone.lab.test.", "A", was(60, "192.0.2.1"), nil), recordSet("later.lab.test.", "A", nil, was(60, "192.0.2.2")), recordSet("lost.lab.test.", "A", was(60, "192.0.2.1"), was(60, "192.0.2.2")),
	}
	for _, server := range []string{c.Authority, c.Resolver} {
		got := c.Seen(t.Context(), list, server)
		var states []string
		for _, a := range got {
			states = append(states, a.State+a.Problem)
		}
		if want := []string{"new", "old", "new", "old", "other", "new", "new", "it answered SERVFAIL", "new", "new", "old", "none"}; !slices.Equal(states, want) {
			t.Error(server, states)
		}
		if want := map[string]uint32{c.Authority: 60, c.Resolver: 17}[server]; got[1].TTL != want || got[10].TTL != 60 {
			t.Error(got[1], got[10])
		}
	}
}
