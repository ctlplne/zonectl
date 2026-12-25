// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// ValidationProfile describes one authorized parent, child and trusted
// validating resolver. It grants no control over signing key material.
type ValidationProfile struct {
	Parent, Child, Resolver string
	Zone, Owner, Address    string
}
type DNSSECStatus struct {
	Source                                              ddi.Source
	ParentTags, PublishedTags, MatchedTags, SigningTags []uint16
	DSTTL, KeyTTL                                       uint32
	ResolverStatus                                      string
	Authenticated, Ready                                bool
}

func (p ValidationProfile) Validate() error {
	for _, endpoint := range []string{p.Parent, p.Child, p.Resolver} {
		a, e := netip.ParseAddrPort(endpoint)
		if e != nil || a.Port() == 0 || a.Addr().Zone() != "" {
			return errors.New("invalid DNSSEC observer endpoint")
		}
	}
	z, ze := ddi.Host(p.Zone)
	n, ne := ddi.Host(p.Owner)
	a, e := netip.ParseAddr(p.Address)
	if ze != nil || ne != nil || z != p.Zone || n != p.Owner || !strings.HasSuffix(n, "."+z) || e != nil || !a.Is4() {
		return errors.New("invalid signed probe target")
	}
	return nil
}
func securedQuery(ctx context.Context, endpoint, name string, typ uint16, recursive bool) (*dns.Msg, error) {
	msg := new(dns.Msg).SetQuestion(name, typ)
	msg.RecursionDesired = recursive
	msg.SetEdns0(1232, true)
	client := dns.Client{Timeout: 2 * time.Second}
	resp, err := exchange(ctx, client, msg, endpoint)
	if err == nil && resp.Truncated {
		client.Net = "tcp"
		resp, err = exchange(ctx, client, msg, endpoint)
	}
	if err != nil || resp.Truncated || !resp.Response || len(resp.Question) != 1 || resp.Question[0] != msg.Question[0] {
		return nil, errors.New("invalid DNSSEC response")
	}
	if !recursive && !resp.Authoritative || recursive && !resp.RecursionAvailable {
		return nil, errors.New("wrong DNS response role")
	}
	return resp, nil
}
func (c Config) CheckValidation(ctx context.Context, p ValidationProfile) DNSSECStatus {
	out := DNSSECStatus{Source: c.source("DNSSEC")}
	if p.Validate() != nil {
		out.Source.Problem = "Invalid validation profile"
		return out
	}
	parent, e1 := securedQuery(ctx, p.Parent, p.Zone, dns.TypeDS, false)
	child, e2 := securedQuery(ctx, p.Child, p.Zone, dns.TypeDNSKEY, false)
	auth, e3 := securedQuery(ctx, p.Child, p.Owner, dns.TypeA, false)
	answer, e4 := securedQuery(ctx, p.Resolver, p.Owner, dns.TypeA, true)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		out.Source.Problem = "Missing authoritative or validating response. Hold promotion."
		return out
	}
	out.compare(p, parent, child, auth, answer)
	return out
}
func (s *DNSSECStatus) compare(p ValidationProfile, parent, child, auth, answer *dns.Msg) {
	s.ResolverStatus = dns.RcodeToString[answer.Rcode]
	s.Authenticated = answer.AuthenticatedData
	var delegation []*dns.DS
	for _, v := range parent.Answer {
		if ds, ok := v.(*dns.DS); ok && strings.EqualFold(ds.Hdr.Name, p.Zone) {
			s.ParentTags = append(s.ParentTags, ds.KeyTag)
			s.DSTTL = ds.Hdr.Ttl
			delegation = append(delegation, ds)
		}
	}
	for _, v := range child.Answer {
		if key, ok := v.(*dns.DNSKEY); ok && strings.EqualFold(key.Hdr.Name, p.Zone) {
			s.PublishedTags = append(s.PublishedTags, key.KeyTag())
			s.KeyTTL = key.Hdr.Ttl
			for _, ds := range delegation {
				if ds.DigestType != dns.SHA256 || key.KeyTag() != ds.KeyTag || key.Algorithm != ds.Algorithm {
					continue
				}
				if ref := key.ToDS(dns.SHA256); ref != nil && strings.EqualFold(ref.Digest, ds.Digest) {
					s.MatchedTags = append(s.MatchedTags, ds.KeyTag)
				}
			}
		}
	}
	matches := func(m *dns.Msg) bool {
		count := 0
		for _, v := range m.Answer {
			if !strings.EqualFold(v.Header().Name, p.Owner) {
				continue
			}
			switch rr := v.(type) {
			case *dns.A:
				if rr.A.String() != p.Address {
					return false
				}
				count++
			case *dns.RRSIG:
				if m == auth && rr.TypeCovered == dns.TypeA && strings.EqualFold(rr.SignerName, p.Zone) {
					s.SigningTags = append(s.SigningTags, rr.KeyTag)
				}
			}
		}
		return count == 1 && m.Rcode == dns.RcodeSuccess
	}
	s.Ready = parent.Rcode == 0 && child.Rcode == 0 && matches(auth) && matches(answer) && len(s.SigningTags) > 0 && len(s.MatchedTags) > 0 && s.Authenticated
	if !s.Ready {
		s.Source.Problem = "Hold promotion. Check parent DS, child DNSKEY and signatures. Restore the last verified delegation before retrying."
	}
}
