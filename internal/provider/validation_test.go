// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"github.com/miekg/dns"
	"net"
	"testing"
)

func TestValidatorNeedsDelegationAndAuthenticatedResult(t *testing.T) {
	p := ValidationProfile{Parent: "192.0.2.20:53", Child: "192.0.2.21:53", Resolver: "192.0.2.22:53", Zone: "edge.signed.test.", Owner: "printer.edge.signed.test.", Address: "192.0.2.50"}
	if e := p.Validate(); e != nil {
		t.Fatal(e)
	}
	// Synthetic public record for DS comparison only. The lab exercises actual validation.
	header := func(name string, typ uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 10}
	}
	k := &dns.DNSKEY{Hdr: header(p.Zone, dns.TypeDNSKEY), Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256, PublicKey: "AAECBA=="}
	ds := k.ToDS(dns.SHA256)
	a := &dns.A{Hdr: header(p.Owner, dns.TypeA), A: net.ParseIP(p.Address)}
	sig := &dns.RRSIG{Hdr: header(p.Owner, dns.TypeRRSIG), SignerName: p.Zone, TypeCovered: dns.TypeA, KeyTag: k.KeyTag()}
	parent := &dns.Msg{Answer: []dns.RR{ds}}
	child := &dns.Msg{Answer: []dns.RR{k}}
	auth := &dns.Msg{Answer: []dns.RR{a, sig}}
	resolver := &dns.Msg{MsgHdr: dns.MsgHdr{AuthenticatedData: true}, Answer: []dns.RR{a}}
	check := func(want bool) {
		t.Helper()
		var v DNSSECStatus
		v.compare(p, parent, child, auth, resolver)
		if v.Ready != want {
			t.Fatal(v)
		}
	}
	check(true)
	resolver.AuthenticatedData = false
	check(false)
	resolver.AuthenticatedData = true
	resolver.Rcode = dns.RcodeServerFailure
	check(false)
	resolver.Rcode = dns.RcodeSuccess
	ds.Digest = "unrelated"
	check(false)
	parent.Answer = nil
	check(false)
}
