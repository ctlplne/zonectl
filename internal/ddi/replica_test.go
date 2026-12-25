// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

func TestSecondaryCoverage(t *testing.T) {
	now := time.Unix(1000, 0)
	source := func(role string) Source { return Source{role, "lab/internal", now, now.Add(time.Minute), ""} }
	a := Assignment{Address: "192.0.2.50", Name: "printer.lab.test."}
	var initial, next uint32 = 0, 1
	r := &Replication{Primary: "192.0.2.10:5300", Secondary: "192.0.2.12:5300", Source: source("PowerDNS secondary"),
		Serials: []SerialPair{{scope.Zone, &initial, &initial}, {scope.Reverse, &next, &next}}}
	s := Snapshot{Scope: scope, Replication: r, Plan: []Assignment{a}, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{}}}
	for _, k := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, source(k))
	}
	for _, q := range []Answer{{Name: a.Name, Type: "A", Values: []string{a.Address, "192.0.2.89"}}, {Name: "50." + scope.Reverse, Type: "PTR", Values: []string{a.Name}}} {
		q.Server = "authority " + r.Primary
		q.TTL = 20
		q.Status = "NOERROR"
		q.Source = source("authority")
		s.Answers = append(s.Answers, q)
		q.Source = source("secondary")
		q.Server = "secondary " + r.Secondary
		r.Answers = append(r.Answers, q)
	}
	r.Answers[0].Values = []string{"192.0.2.89", a.Address}
	if !s.Complete(now) || s.ReplicaProblem(now) != "" {
		t.Fatal("reordered values or zero SOA rejected")
	}
	for name, mutate := range map[string]func(){
		"serial":                   func() { r.Serials[0].Secondary = &next },
		"missing":                  func() { r.Serials[0].Primary = nil },
		"stale":                    func() { r.Source.Expires = now },
		"same serial wrong values": func() { r.Answers[0].Values = []string{"192.0.2.46"} },
		"ttl":                      func() { r.Answers[0].TTL++ },
		"foreign":                  func() { r.Answers[0].Source.Location = "other/view" },
		"wrong owner":              func() { r.Answers[0].Name = "other.lab.test." },
		"partial":                  func() { r.Answers = r.Answers[:1] },
		"refused":                  func() { r.Answers[0].Source.Problem = "refused" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := *r
			r.Serials = append([]SerialPair{}, r.Serials...)
			r.Answers = append([]Answer{}, r.Answers...)
			mutate()
			if s.Complete(now) || s.ReplicaProblem(now) == "" {
				t.Error("accepted incomplete secondary evidence")
			}
			*r = copy
		})
	}
}
