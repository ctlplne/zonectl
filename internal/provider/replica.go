// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

func serial(ctx context.Context, endpoint, zone string) *uint32 {
	msg, e := securedQuery(ctx, endpoint, zone, dns.TypeSOA, false)
	if e != nil || msg.Rcode != dns.RcodeSuccess {
		return nil
	}
	var out *uint32
	for _, rr := range msg.Answer {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		if out != nil || !strings.EqualFold(soa.Hdr.Name, zone) || soa.Hdr.Class != dns.ClassINET {
			return nil
		}
		out = &soa.Serial
	}
	return out
}

func (c Config) replica(ctx context.Context, answers []ddi.Answer) *ddi.Replication {
	r := &ddi.Replication{Primary: c.Authority, Secondary: c.Secondary, Source: c.source("PowerDNS secondary")}
	for _, zone := range []string{c.Scope.Zone, c.Scope.Reverse} {
		r.Serials = append(r.Serials, ddi.SerialPair{Zone: zone, Primary: serial(ctx, c.Authority, zone), Secondary: serial(ctx, c.Secondary, zone)})
	}
	c.Authority = c.Secondary
	var asked []ddi.Answer
	for _, a := range answers {
		if a.Source.System == "authority" {
			asked = append(asked, a)
		}
	}
	r.Answers = parallel(len(asked), func(i int) ddi.Answer {
		b := c.Lookup(ctx, true, asked[i].Name, dns.StringToType[asked[i].Type])
		b.Source.System = "secondary"
		b.Server = "secondary " + c.Secondary
		return b
	})
	return r
}

// CaughtUp waits for the secondary to have the serials of the primary. After a
// write, the transfer takes a moment. It reports false only if both servers
// answer and still differ. The full comparison judges every other problem.
func (c Config) CaughtUp(ctx context.Context, wait time.Duration) bool {
	if c.Secondary == "" {
		return true
	}
	for end := time.Now().Add(wait); ; {
		behind := false
		for _, zone := range []string{c.Scope.Zone, c.Scope.Reverse} {
			a, b := serial(ctx, c.Authority, zone), serial(ctx, c.Secondary, zone)
			if a == nil || b == nil {
				return true
			}
			behind = behind || *a != *b
		}
		if !behind {
			return true
		}
		if ctx.Err() != nil || time.Now().After(end) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}
