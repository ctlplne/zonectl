package ddi

import (
	"errors"
	"net/netip"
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

func Verify(p Plan, client ClientReport, s Snapshot, resolver string, now time.Time) error {
	a := p.Claim
	ns, err := netip.ParseAddrPort(resolver)
	if err != nil || client.ID != p.ID || client.Revision != Fingerprint(p) || client.Device != a.Device || client.Address != a.Address ||
		client.DNS != ns.Addr().String() || strings.TrimSuffix(p.Scope.Zone, ".") != client.Domain || client.Forward != a.Address || client.Reverse != a.Name ||
		client.Location != p.Scope.Site+"/"+p.Scope.View || client.Bound <= 0 || client.Bound >= client.Renewed || client.Renewed > client.Queried ||
		client.Queried > now.Unix() || client.Renewed <= now.Unix()-30 || client.Lifetime <= 0 {
		return errors.New("client acquisition, renewal, options and DNS must be current and match this revision")
	}
	if s.Network.DDNS {
		return errors.New("Kea has dynamic DNS enabled. Check ownership of the published records")
	}
	if !s.Managed() || s.replicaTarget() != p.Secondary || s.Scope != p.Scope || !s.Complete(now) || !s.HasDNSPaths(a, now) {
		return errors.New("incomplete observation coverage")
	}
	if s.Network.Options["domain-name-servers"] != client.DNS || s.Network.Options["domain-name"] != client.Domain {
		return errors.New("Kea options differ from client configuration")
	}
	live := false
	for _, l := range s.Network.Leases {
		if l.Address == a.Address || l.Device == a.Device {
			if live || l.Start > now.Unix() || l.Address != a.Address || l.Device != a.Device || l.End <= now.Unix() || l.State != 0 || l.Start < client.Renewed-2 || l.End-l.Start != client.Lifetime {
				return errors.New("live lease differs from client observation")
			}
			live = true
		}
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
		{p.Scope.Zone, a.Name, "A", a.Address},
		{p.Scope.Reverse, rev, "PTR", a.Name},
	} {
		found := false
		for _, r := range s.Records {
			if r.Zone != target.zone || r.Name != target.name {
				continue
			}
			if found || r.Type != target.typ || r.TTL != PublishTTL || len(r.Values) != 1 || r.Values[0] != target.value || len(r.Disabled) > 0 || r.HasComments || r.Policy != "" {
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
			!(ans.Name == a.Name && ans.Type == "A" || ans.Name == rev && ans.Type == "PTR") {
			return false
		}
		seen[src.System+ans.Type] = true
	}
	return len(seen) == 4
}
