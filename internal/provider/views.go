// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Each profile pins the owner and both observers. API callers cannot supply
// an arbitrary query name, destination or source address.
type View struct {
	Name, Owner, Authority, Resolver, Expected string
}
type ViewResult struct {
	Name, Owner, Expected string
	Authority, Resolver   ddi.Answer
	Matched               bool
	Explanation           string
	RecheckAfter          *time.Time
}

func (c Config) validateViews() error {
	seen := map[[2]string]bool{}
	for _, v := range c.Views {
		h, err := ddi.Host(v.Owner)
		ip, ie := netip.ParseAddr(v.Expected)
		key := [2]string{v.Name, v.Owner}
		if seen[key] || strings.TrimSpace(v.Name) == "" || strings.ContainsAny(v.Name, "/\n\r") || err != nil || v.Owner != h || !c.Scope.InZone(h) || ie != nil || !ip.Is4() {
			return errors.New("expected a unique authorized view and in-zone A record")
		}
		seen[key] = true
		if err := endpoints(v.Authority, v.Resolver); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) CheckViews(ctx context.Context) []ViewResult {
	results := []ViewResult{}
	for _, v := range c.Views {
		probe := c
		probe.Scope.View = v.Name
		probe.Authority, probe.Resolver = v.Authority, v.Resolver
		r := ViewResult{Name: v.Name, Owner: v.Owner, Expected: v.Expected}
		r.Authority = probe.Lookup(ctx, true, v.Owner, dns.TypeA)
		r.Resolver = probe.Lookup(ctx, false, v.Owner, dns.TypeA)
		results = append(results, r)
	}
	now := time.Now()
	for i := range results {
		results[i].explain(now)
	}
	return results
}

func (v *ViewResult) explain(now time.Time) {
	a, r := v.Authority, v.Resolver
	v.Matched = false
	v.RecheckAfter = nil
	switch {
	case !a.Source.Fresh(now) || !r.Source.Fresh(now):
		v.Explanation = "A required observer is unavailable or expired. Repeat both lookups."
	case a.Status != "NOERROR" || !slices.Equal(a.Values, []string{v.Expected}):
		v.Explanation = "The authority differs from this view's expected answer. Check the zone before waiting for caches."
	case r.Status == "NOERROR" && slices.Equal(a.Values, r.Values):
		v.Matched = true
		v.Explanation = "Both observers returned the expected address."
	default:
		ttl := r.TTL
		v.Explanation = "Resolver differs. Check forwarding and policy."
		if r.NegativeTTL != nil {
			ttl = *r.NegativeTTL
			v.Explanation = "Resolver returned a negative answer. Recheck after its advertised cache interval."
		} else if ttl > 0 {
			v.Explanation = "Resolver returned a different address. Recheck after its advertised cache interval."
		}
		if ttl > 0 {
			when := r.Source.Observed.Add(time.Duration(ttl) * time.Second)
			v.RecheckAfter = &when
		}
	}
}
