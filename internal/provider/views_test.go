// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"github.com/miekg/dns"
	"testing"
	"time"
	"zonectl/internal/ddi"
)

func TestViewDiagnostics(t *testing.T) {
	now := time.Unix(1000, 0)
	src := ddi.Source{System: "resolver", Observed: now, Expires: now.Add(time.Minute)}
	answer := ddi.Answer{Status: "NOERROR", Values: []string{"192.0.2.46"}, TTL: 20, Source: src}
	v := ViewResult{Authority: answer, Resolver: answer, Expected: "192.0.2.46"}
	v.explain(now)
	if !v.Matched || v.RecheckAfter != nil {
		t.Fatal(v)
	}
	v.Resolver.Values = []string{"192.0.2.98"}
	v.explain(now)
	if v.Matched || v.RecheckAfter == nil || v.RecheckAfter.Unix() != 1020 {
		t.Fatal(v)
	}
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: "lab.test.", Class: dns.ClassINET, Ttl: 12}, Minttl: 8}
	response := &dns.Msg{Ns: []dns.RR{soa}}
	v.Resolver.Values = nil
	v.Resolver.Status = "NXDOMAIN"
	v.Resolver.NegativeTTL = negativeTTL("printer.lab.test.", response)
	v.explain(now)
	if v.Matched || v.RecheckAfter == nil || v.RecheckAfter.Unix() != 1008 {
		t.Fatal(v)
	}
	soa.Hdr.Ttl = 2
	if n := negativeTTL("printer.lab.test.", response); n == nil || *n != 2 {
		t.Fatal(n)
	}
	if negativeTTL("other.test.", response) != nil {
		t.Fatal("accepted unrelated negative SOA")
	}
	response.Ns = append(response.Ns, soa)
	if negativeTTL("printer.lab.test.", response) != nil {
		t.Fatal("ambiguous negative SOA")
	}
	v.Authority.Values = nil
	v.explain(now)
	if v.Matched || v.RecheckAfter != nil {
		t.Fatal("authority issue presented as cache delay")
	}
	v.Authority = answer
	v.Resolver = answer
	v.explain(now.Add(time.Minute))
	if v.Matched || v.RecheckAfter != nil {
		t.Fatal("expired match")
	}
	if endpoints("127.0.0.1:53", "[::ffff:127.0.0.1]:53") == nil {
		t.Fatal("same observer twice")
	}
	if endpoints("example.invalid:53") == nil {
		t.Fatal("unconfigured endpoint accepted")
	}
}
