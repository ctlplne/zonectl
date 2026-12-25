// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"strings"
	"testing"
	"time"
)

func TestCacheAdvice(t *testing.T) {
	observed := time.Unix(1000, 200000000)
	now := observed.Add(2 * time.Second)
	src := func(role string) Source {
		return Source{System: role, Location: "lab/internal", Observed: observed, Expires: observed.Add(30 * time.Second)}
	}
	ttl := uint32(10)
	assignment := Assignment{Address: "192.0.2.100", Name: "station-77.lab.test.", Device: "02:00:00:00:00:77"}
	a := Answer{Source: src("authority"), Name: assignment.Name, Type: "A", Status: "NXDOMAIN", NegativeTTL: &ttl}
	r := Answer{Source: src("resolver"), Name: a.Name, Type: a.Type, Server: "resolver 192.0.2.10:53", Status: "NOERROR", Values: []string{assignment.Address}, TTL: 600}
	s := Snapshot{Scope: scope, Plan: []Assignment{assignment}, Answers: []Answer{a, r}}
	n := 0
	for _, f := range s.Findings(now) {
		if f.Source == r.Server && strings.Contains(f.Problem, "positive") && strings.Contains(f.Action, "1970-01-01T00:26:41Z") {
			n++
		}
	}
	if n != 1 {
		t.Fatal("missing cache deadline for an answer matching the plan", s.Findings(now))
	}
	for _, alter := range []func(*Answer){
		func(x *Answer) { x.Source.Location = "other/view" },
		func(x *Answer) { x.Source.Problem = "offline" },
		func(x *Answer) { x.Source.Expires = now },
		func(x *Answer) { x.NegativeTTL = nil },
		func(x *Answer) { x.Status = "SERVFAIL" },
		func(x *Answer) { x.Name = "other.lab.test." },
		func(x *Answer) { x.Type = "PTR" },
	} {
		other := a
		alter(&other)
		s.Answers = []Answer{other, r}
		if problem, _ := s.cacheAdvice(r, now); problem != "" {
			t.Fatal("inferred timing without current matching authority", problem)
		}
	}
	s.Answers = []Answer{a, a, r}
	if problem, _ := s.cacheAdvice(r, now); problem != "" {
		t.Fatal("duplicate authorities")
	}
	a.Values = []string{assignment.Name}
	a.Status = "NOERROR"
	a.NegativeTTL = nil
	a.Name = "100.2.0.192.in-addr.arpa."
	a.Type = "PTR"
	r.Status = "NXDOMAIN"
	r.NegativeTTL = &ttl
	r.Values = nil
	r.Name, r.Type = a.Name, a.Type
	s.Answers = []Answer{r, a}
	problem, action := s.cacheAdvice(r, now)
	if !strings.Contains(problem, "PTR") || !strings.Contains(problem, "negative") || !strings.Contains(action, "1970-01-01T00:16:51Z") {
		t.Fatal(problem, action)
	}
	if _, action = s.cacheAdvice(r, observed.Add(11*time.Second)); !strings.Contains(action, "now") {
		t.Fatal(action)
	}
	if problem, _ := s.cacheAdvice(r, observed.Add(31*time.Second)); problem != "" {
		t.Fatal("expired resolver reused")
	}
}
