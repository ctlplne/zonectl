// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

func TestAnswersOfTheNewAuthority(t *testing.T) {
	glue := "192.0.2.3"
	servers(t, map[string]dns.HandlerFunc{"192.0.2.30:53": func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative = true
		switch name := q.Question[0].Name; {
		case name == "a.lab.test.":
			m.Answer = []dns.RR{rr(t, "a.lab.test. 60 IN A 192.0.2.2"), rr(t, "a.lab.test. 60 IN A 192.0.2.1")}
		case name == "mx.lab.test.":
			m.Answer = []dns.RR{rr(t, "mx.lab.test. 60 IN MX 10 MAIL.lab.test.")}
		case strings.HasSuffix(name, "branch.lab.test."):
			m.Authoritative = false
			m.Ns = []dns.RR{rr(t, "branch.lab.test. 60 IN NS ns.branch.lab.test.")}
			m.Extra = []dns.RR{rr(t, "ns.branch.lab.test. 60 IN A "+glue)}
		}
		w.WriteMsg(m)
	}})
	c := Config{Authority: "192.0.2.30:53", Scope: ddi.Scope{Zone: "lab.test."}}
	set := func(name, typ string, ttl uint32, values ...string) ddi.MoveSet {
		return ddi.MoveSet{Zone: "lab.test.", Name: name, Type: typ, TTL: ttl, Values: values}
	}
	good := []ddi.MoveSet{set("a.lab.test.", "A", 60, "192.0.2.1", "192.0.2.2"), set("mx.lab.test.", "MX", 60, "10 mail.lab.test."), set("branch.lab.test.", "NS", 60, "ns.branch.lab.test."), set("ns.branch.lab.test.", "A", 60, "192.0.2.3"), set("deep.branch.lab.test.", "TXT", 60, `"hidden"`)}
	if wrong, err := c.Answers(t.Context(), good, 20); err != nil || len(wrong) != 0 {
		t.Fatal(wrong, err)
	}
	glue = "192.0.2.99"
	bad := []ddi.MoveSet{set("a.lab.test.", "A", 60, "192.0.2.1"), set("mx.lab.test.", "MX", 300, "10 mail.lab.test."), set("none.lab.test.", "A", 60, "192.0.2.4"), good[3]}
	if wrong, err := c.Answers(t.Context(), bad, 20); err != nil || strings.Join(wrong, ",") != "a.lab.test. A,mx.lab.test. MX,none.lab.test. A,ns.branch.lab.test. A" {
		t.Fatal(wrong, err)
	}
	if wrong, _ := c.Answers(t.Context(), bad, 2); len(wrong) != 2 {
		t.Fatal("no limit", wrong)
	}
	c.Authority = "192.0.2.31:53"
	if _, err := c.Answers(t.Context(), good, 20); err == nil {
		t.Fatal("a silent server passed")
	}
}

func TestValuesHaveNoHeader(t *testing.T) {
	for typ, values := range map[string][2]string{"TYPE65280": {`\# 4 0A0000FF`, `\# 4 0a0000ff`}, "TXT": {`"a" "b"`, `"a" "b"`}, "MX": {"10 Mail.lab.test.", "10 mail.lab.test."}, "CAA": {`0 issue "ca.example"`, `0 issue "ca.example"`}} {
		if got := shared(ddi.Record{Name: "x.lab.test.", Type: typ, TTL: 60, Values: []string{values[0]}}); len(got) != 1 || got[0] != values[1] {
			t.Errorf("%s: %q, want %q", typ, got, values[1])
		}
	}
}
