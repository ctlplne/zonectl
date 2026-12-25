// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"github.com/miekg/dns"
	"time"
)

func (s Snapshot) replicaTarget() string {
	if s.Replication == nil {
		return ""
	}
	return s.Replication.Secondary
}

// A missing SOA and serial zero are distinct observations.
type SerialPair struct {
	Zone               string
	Primary, Secondary *uint32
}
type Replication struct {
	Source             Source
	Primary, Secondary string
	Serials            []SerialPair
	Answers            []Answer
}

// ReplicaProblem compares only the two scoped zones and the questions actually
// asked at the primary. Equal serials alone cannot prove equal answers.
func (s Snapshot) ReplicaProblem(now time.Time) string {
	r := s.Replication
	if r == nil {
		return ""
	}
	location := s.Scope.Site + "/" + s.Scope.View
	if !r.Source.Fresh(now) || r.Source.Location != location || r.Primary == "" || r.Secondary == "" || r.Primary == r.Secondary {
		return "Secondary coverage unavailable or expired"
	}
	if len(r.Serials) != 2 {
		return "Missing a zone revision"
	}
	for i, zone := range []string{s.Scope.Zone, s.Scope.Reverse} {
		pair := r.Serials[i]
		if pair.Zone != zone || pair.Primary == nil || pair.Secondary == nil {
			return "Missing authoritative SOA for " + zone
		}
		if *pair.Primary != *pair.Secondary {
			return "Zone serials differ for " + zone
		}
	}
	count := 0
	for _, a := range s.Answers {
		if a.Source.System != "authority" {
			continue
		}
		if count >= len(r.Answers) || count/2 >= len(s.Plan) {
			return "Missing secondary answer"
		}
		target := s.Plan[count/2]
		name, typ := target.Name, AddressType(target.Address)
		if count%2 != 0 {
			name, _ = dns.ReverseAddr(target.Address)
			typ = "PTR"
		}
		if name == "" || a.Name != name || a.Type != typ {
			return "Unmatched secondary question"
		}
		b := r.Answers[count]
		count++
		if !a.Source.Fresh(now) || !b.Source.Fresh(now) || a.Source.Location != location || b.Source.Location != location || b.Source.System != "secondary" || a.Server != "authority "+r.Primary || b.Server != "secondary "+r.Secondary {
			return "Authoritative answer unavailable for " + a.Name
		}
		if a.Name != b.Name || a.Type != b.Type || a.Status != b.Status || a.Status != "NOERROR" && a.Status != "NXDOMAIN" || a.TTL != b.TTL || !sameValues(a.Values, b.Values) {
			return "Authoritative answers differ for " + a.Name + " " + a.Type
		}
	}
	asked := len(s.Plan)
	if s.Sampled > 0 {
		asked = min(asked, s.Sampled)
	}
	if count == 0 || count != len(r.Answers) || count != 2*asked {
		return "Incomplete secondary answer coverage"
	}
	return ""
}
