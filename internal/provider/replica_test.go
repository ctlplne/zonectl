// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

func TestCaughtUp(t *testing.T) {
	var primary, secondary atomic.Uint32
	servers := map[string]*atomic.Uint32{"primary:53": &primary, "secondary:53": &secondary}
	old := dialDNS
	t.Cleanup(func() { dialDNS = old })
	dialDNS = func(_ context.Context, _, addr string) (net.Conn, error) {
		here, there := net.Pipe()
		go func() {
			defer there.Close()
			conn := &dns.Conn{Conn: there}
			q, err := conn.ReadMsg()
			if err != nil {
				return
			}
			m := new(dns.Msg).SetReply(q)
			m.Authoritative = true
			if v := servers[addr].Load(); v == 0 {
				m.Rcode = dns.RcodeServerFailure
			} else {
				m.Answer = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.lab.test.", Mbox: "h.lab.test.", Serial: v}}
			}
			conn.WriteMsg(m)
		}()
		return here, nil
	}
	c := Config{Authority: "primary:53", Scope: ddi.Scope{Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}}
	ctx := context.Background()
	if !c.CaughtUp(ctx, time.Second) {
		t.Fatal("a site without a secondary has nothing to wait for")
	}
	c.Secondary = "secondary:53"
	primary.Store(8)
	secondary.Store(7)
	if c.CaughtUp(ctx, 700*time.Millisecond) {
		t.Fatal("an old secondary was accepted")
	}
	time.AfterFunc(300*time.Millisecond, func() { secondary.Store(8) })
	if !c.CaughtUp(ctx, 5*time.Second) {
		t.Fatal("did not wait for the transfer")
	}
	// The full comparison explains a server that does not answer.
	secondary.Store(0)
	start := time.Now()
	if !c.CaughtUp(ctx, 5*time.Second) || time.Since(start) > 2*time.Second {
		t.Fatal("waited for a server that is down")
	}
}
