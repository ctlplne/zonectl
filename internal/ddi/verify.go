// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ClientReport is submitted by a trusted observer, separately from the worker.
// The timestamps are UTC epoch seconds from the DHCP client's event hook.
type ClientReport struct {
	ID, Revision, Device, Address, DNS, Domain, Forward, Reverse, Location string
	Bound, Renewed, Queried, Lifetime                                      int64
}

// ReportAge is how old the client's own DNS checks may be. The lease itself is
// checked against Kea at the time of verification.
const ReportAge = 2 * time.Minute

// domains reads the domain name or search list. It may differ from the zone in
// which the device is published, so it is only compared with the Kea option.
func domains(list string) []string {
	out := strings.FieldsFunc(strings.ToLower(list), func(r rune) bool { return r == ',' || r == ' ' })
	for i, d := range out {
		out[i] = strings.TrimSuffix(d, ".")
	}
	return out
}

// servers reads a list of DNS servers in the order of preference. Kea separates
// them with commas and DHCP clients report them with spaces. An unreadable list
// is empty, so it never matches a real one.
func servers(list string) []netip.Addr {
	var out []netip.Addr
	for _, part := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		ip, err := netip.ParseAddr(part)
		if err != nil {
			return nil
		}
		out = append(out, ip)
	}
	return out
}

// ClockSkew is how far the clocks of the client, Kea and zonectl may differ.
const ClockSkew = 30 // seconds

// plain rewrites the notations that other systems use for the same values.
func (client ClientReport) plain(s Scope) ClientReport {
	if id, err := s.Identifier(strings.TrimSpace(client.Device)); err == nil {
		client.Device = id
	}
	for _, x := range []*string{&client.Address, &client.Forward} {
		if ip, err := netip.ParseAddr(strings.TrimSpace(*x)); err == nil {
			*x = ip.String()
		}
	}
	if name, err := Host(client.Reverse); err == nil {
		client.Reverse = name
	}
	return client
}

// check explains the first way in which a report does not support this plan.
func (client ClientReport) check(p Plan, resolver string, now time.Time) error {
	a := p.Claim
	client = client.plain(p.Scope)
	ns, err := netip.ParseAddrPort(resolver)
	age := now.Unix() - client.Queried
	for _, x := range []struct {
		wrong bool
		why   string
	}{
		{err != nil, "this site has no usable resolver address"},
		{client.ID != p.ID || client.Revision != Fingerprint(p), "the report belongs to another change or revision"},
		{client.Location != p.Scope.Site+"/"+p.Scope.View, "the report comes from another site or view"},
		{client.Device != a.Device, "the report comes from another device"},
		{client.Address != a.Address, "the client received " + client.Address + ", not " + a.Address},
		{err == nil && !slices.Contains(servers(client.DNS), ns.Addr()), "the client did not receive this site's DNS server"},
		{client.Forward != a.Address, "the client's forward lookup returned another address"},
		{client.Reverse != a.Name, "the client's reverse lookup returned another name"},
		{client.Lifetime <= 0 || client.Bound <= 0, "the report has no lease times"},
		{client.Bound >= client.Renewed, "the client has not renewed its lease yet. Wait for a renewal and collect a new report"},
		{client.Renewed > client.Queried || age < -ClockSkew, "the report times are out of order. Check the client's clock"},
		{client.Queried-client.Renewed >= client.Lifetime, "the client's lease had run out when it checked DNS"},
		{age > int64(ReportAge/time.Second), fmt.Sprintf("the report is %d seconds old. Collect a new one and submit it within %d seconds", age, int64(ReportAge/time.Second))},
	} {
		if x.wrong {
			return errors.New(x.why)
		}
	}
	return nil
}

// Verify needs a recent client report and independent proof from Kea and DNS
// that the same device still holds the address now.
func Verify(p Plan, client ClientReport, s Snapshot, resolver string, now time.Time) error {
	a := p.Claim
	if err := client.check(p, resolver, now); err != nil {
		return err
	}
	if s.Network.DDNS {
		return errors.New("Kea has dynamic DNS enabled. Check ownership of the published records")
	}
	if !s.Managed() || s.replicaTarget() != p.Secondary || s.Scope != p.Scope || !s.Complete(now) || !s.HasDNSPaths(a, now) {
		return errors.New("incomplete observation coverage")
	}
	server, domain := p.Scope.resolverOptions()
	if !slices.Equal(servers(s.Network.Options[server]), servers(client.DNS)) || !slices.Equal(domains(s.Network.Options[domain]), domains(client.Domain)) {
		return errors.New("Kea options differ from client configuration")
	}
	live := false
	for _, l := range s.Network.Leases {
		if l.Address != a.Address {
			// An address the device had before does not matter once it has ended.
			if l.Device == a.Device && l.State == 0 && l.End > now.Unix() {
				return errors.New("the device also holds a lease for " + l.Address + ". Wait until it ends or the device renews again")
			}
			continue
		}
		if live || l.Device != a.Device || l.End <= now.Unix() || l.State != 0 || l.End-l.Start < client.Lifetime {
			return errors.New("live lease differs from client observation")
		}
		// Both must know the same end, or Kea a later one. The start is no measure.
		// From version 3 on, Kea answers an early renewal with the time that is
		// left, and stores nothing new.
		if l.Start > now.Unix()+ClockSkew || l.End < client.Renewed+client.Lifetime-ClockSkew {
			return fmt.Errorf("Kea and the client disagree about the time of the renewal by more than %d seconds. Check the clocks of the client, Kea and zonectl", ClockSkew)
		}
		live = true
	}
	if !live {
		return errors.New("renewed lease not observed")
	}
	digest, err := ReservationDigest(s.Network, a)
	if err != nil || digest == "" {
		return errors.New("expected one matching Kea reservation")
	}
	rev, _ := dns.ReverseAddr(a.Address)
	for _, target := range []struct{ zone, name, typ, value string }{
		{p.Scope.Zone, a.Name, AddressType(a.Address), a.Address},
		{p.Scope.Reverse, rev, "PTR", a.Name},
	} {
		found := false
		for _, r := range s.Records {
			if r.Zone != target.zone || r.Name != target.name || r.Beside(target.typ) {
				continue
			}
			if found || r.Type != target.typ || r.TTL != p.TTL() || len(r.Values) != 1 || r.Values[0] != target.value || len(r.Disabled) > 0 || r.HasComments || r.Policy != "" {
				return errors.New("published record changed before verification")
			}
			found = true
		}
		if !found {
			return errors.New("missing published record at provider")
		}
	}
	for _, ans := range s.Answers {
		want := a.Address
		if ans.Type == "PTR" {
			want = a.Name
		}
		if ans.Status != "NOERROR" || len(ans.Values) != 1 || ans.Values[0] != want {
			return errors.New("DNS answer differs")
		}
	}
	return nil
}

// HasDNSPaths requires one live answer for each owner, type and role at this site.
// A repeated response from the same observer cannot stand in for another view.
func (s Snapshot) HasDNSPaths(a Assignment, now time.Time) bool {
	if len(s.Answers) != 4 || a.Name == "" {
		return false
	}
	rev, e := dns.ReverseAddr(a.Address)
	if e != nil {
		return false
	}
	seen := map[string]bool{}
	for _, ans := range s.Answers {
		src := ans.Source
		if !src.Fresh(now) || src.Location != s.Scope.Site+"/"+s.Scope.View ||
			(src.System != "resolver" && src.System != "authority") ||
			!(ans.Name == a.Name && ans.Type == AddressType(a.Address) || ans.Name == rev && ans.Type == "PTR") {
			return false
		}
		seen[src.System+ans.Type] = true
	}
	return len(seen) == 4
}
