// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"time"
)

// Compare the same owner and type in one site view. A cached result can
// agree with the CSV long after the authority removed the record.
func (s Snapshot) cacheAdvice(r Answer, now time.Time) (string, string) {
	location := s.Scope.Site + "/" + s.Scope.View
	if r.Source.System != "resolver" || r.Source.Location != location || !r.Source.Fresh(now) {
		return "", ""
	}
	var authority *Answer
	for i := range s.Answers {
		a := &s.Answers[i]
		if a.Name != r.Name || a.Type != r.Type || a.Source.System != "authority" || a.Source.Location != location {
			continue
		}
		if authority != nil {
			return "", ""
		}
		authority = a
	}
	if authority == nil || !authority.Source.Fresh(now) ||
		(authority.Status == r.Status && sameValues(authority.Values, r.Values)) {
		return "", ""
	}
	usable := func(a Answer) bool {
		if len(a.Values) > 0 {
			return a.Status == "NOERROR" && a.NegativeTTL == nil
		}
		return (a.Status == "NXDOMAIN" || a.Status == "NOERROR") && a.NegativeTTL != nil
	}
	if !usable(*authority) || !usable(r) {
		return "", ""
	}
	ttl := r.TTL
	kind := "positive"
	if r.NegativeTTL != nil {
		ttl = *r.NegativeTTL
		kind = "negative"
	}
	problem := fmt.Sprintf("%s differs from the authority. Resolver returned a %s answer with a %d-second TTL.", r.Type, kind, ttl)
	deadline := r.Source.Observed.Add(time.Duration(ttl) * time.Second).UTC()
	if !deadline.After(now) {
		return problem, "Repeat both lookups now. Check forwarding and cache policy if the answers still differ."
	}
	// Round up to avoid suggesting an early retry.
	if deadline.Nanosecond() != 0 {
		deadline = deadline.Truncate(time.Second).Add(time.Second)
	}
	return problem, "Keep the address on hold. Repeat both lookups after " + deadline.Format(time.RFC3339) + ". Check forwarding and policy if they still differ."
}
