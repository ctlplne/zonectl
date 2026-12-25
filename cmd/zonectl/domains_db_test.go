// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

func TestDomainsFromCheckToRepair(t *testing.T) {
	b := newBench(t)
	var down, moved atomic.Bool
	l := &conns{c: make(chan net.Conn), done: make(chan struct{})}
	restore := provider.SetDNSDialer(func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr != "192.0.2.20:53" && (addr != "192.0.2.21:53" || down.Load()) {
			return nil, errors.New("refused")
		}
		here, there := net.Pipe()
		select {
		case l.c <- there:
			return here, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		add := func(s string) { rr, _ := dns.NewRR(s); m.Answer = append(m.Answer, rr) }
		switch q.Question[0].Qtype {
		case dns.TypeNS:
			add("edge.test. 10 IN NS ns1.other.test.")
			if moved.Load() {
				add("edge.test. 10 IN NS ns9.elsewhere.test.")
			}
		case dns.TypeSOA:
			add("edge.test. 10 IN SOA ns1.other.test. admin.edge.test. 9 60 30 3600 10")
		}
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { restore(); srv.Shutdown() })
	b.Domains = []provider.DomainWatch{{Name: "edge.test.", Parents: []string{"192.0.2.20:53"}, Servers: []string{"192.0.2.21:53"}}}

	var out domainReport
	open := func() string {
		var list []string
		for _, a := range out.Alerts {
			if a.State == "open" {
				list = append(list, a.Level+" "+a.Owner)
			}
		}
		return strings.Join(list, ",")
	}
	b.do("developer", "domains", nil, 200, &out)
	if !out.Stale || out.Checked != nil || len(out.Domains) != 1 {
		t.Fatal(out)
	}
	b.do("developer", "delegation", obj{"Check": "now"}, 403, nil)
	b.do("trstctl", "domains", nil, 403, nil)
	b.do("netops", "delegation", obj{"Check": "later"}, 400, nil)
	b.do("netops", "register", "domain\n", 400, nil)
	b.do("netops", "delegation", obj{"Check": "now"}, 200, &out)
	if open() != "warning Nobody recorded" || out.Stale {
		t.Fatal(out)
	}
	register := "domain,registrar,owner,expires,renewal,nameservers\nedge.test,Registrar A,Web team,2099-01-01,manual,ns1.other.test\n"
	b.do("netops", "register", register, 200, &out)
	if open() != "" || len(out.Alerts) != 1 || out.Alerts[0].State != "fixed" || out.Next != "Nothing is waiting." {
		t.Fatal(out)
	}
	if got := b.leaving()["domains.csv"]; !strings.HasSuffix(got, "\nedge.test.,Registrar A,Web team,2099-01-01,manual,ns1.other.test.\n") {
		t.Fatalf("whoever leaves loses the register: %q", got)
	}
	moved.Store(true)
	b.do("netops", "delegation", obj{"Check": "now"}, 200, &out)
	if open() != "warning Web team" || !strings.Contains(out.Alerts[0].Problem, "unexpected ns9.elsewhere.test.") {
		t.Fatal(out)
	}
	count := func(kind string) (n int) {
		if err := b.DB.Do(t.Context(), false, func(tx *store.Tx) error {
			return tx.QueryRow(t.Context(), "SELECT count(*)::int FROM zonectl.events WHERE kind=$1", kind).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count("domain-alert")
	b.do("netops", "delegation", obj{"Check": "now"}, 200, &out)
	if count("domain-alert") != before {
		t.Fatal("repeated an alert")
	}
	// The overview and metrics carry it, and an outage is not a repair.
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second round uses the cache
		s := across(t.Context(), e, e.sites, func(ctx context.Context, s *estateSite, h *store.Head) siteSummary {
			return s.summary(ctx, entry(s, b.Users[0]), time.Now(), h)
		})[0]
		if len(s.Attention) != 1 || s.Attention[0].State != ddi.DomainState || s.Attention[0].Name != "edge.test." {
			t.Fatal(s)
		}
		for _, x := range s.samples() {
			if x.name == "zonectl_domain_problems" && strings.HasSuffix(x.labels, `level="warning"`) && x.value != 1 || strings.HasSuffix(x.labels, `role="operator"`) && x.value != 0 || strings.Contains(x.labels, "edge.test") {
				t.Fatal(x)
			}
		}
	}
	moved.Store(false)
	down.Store(true)
	b.do("netops", "delegation", obj{"Check": "now"}, 200, &out)
	if open() != "urgent Web team,warning Web team" || out.Alerts[1].Confirmed || !out.Alerts[0].Confirmed {
		t.Fatal(out)
	}
	down.Store(false)
	b.do("netops", "delegation", obj{"Check": "now"}, 200, &out)
	if open() != "" {
		t.Fatal(out)
	}
	// The watcher runs when due and not again after a restart.
	runs := count("domain-check")
	if err := b.domainsDue(t.Context(), time.Now()); err != nil || count("domain-check") != runs {
		t.Fatal("checked too early", err)
	}
	if err := b.domainsDue(t.Context(), time.Now().Add(domainEvery+time.Minute)); err != nil || count("domain-check") != runs+1 {
		t.Fatal("did not check when due", err)
	}
}
