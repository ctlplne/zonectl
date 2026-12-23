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
	if s.Scope != p.Scope || len(s.Sources) != 4 || len(s.Answers) != 4 {
		return errors.New("incomplete observation coverage")
	}
	for _, src := range s.Sources {
		if !src.Fresh(now) {
			return errors.New("provider observation unavailable")
		}
	}
	live := false
	for _, l := range s.Network.Leases {
		if l.Address == a.Address || l.Device == a.Device {
			if l.Address != a.Address || l.Device != a.Device || l.End <= now.Unix() || l.State != 0 || l.Start < client.Renewed-2 || l.End-l.Start != client.Lifetime {
				return errors.New("live lease differs from client observation")
			}
			live = true
		}
	}
	if !live {
		return errors.New("renewed lease not observed")
	}
	reserved := false
	for _, r := range s.Network.Reservations {
		if r.Address == a.Address && r.Device == a.Device && strings.TrimSuffix(r.Name, ".")+"." == a.Name {
			reserved = true
		}
	}
	if !reserved {
		return errors.New("matching reservation not found")
	}
	rev, _ := dns.ReverseAddr(a.Address)
	seen := map[string]bool{}
	for _, ans := range s.Answers {
		src := ans.Source
		if !src.Fresh(now) || src.Location != client.Location || (src.System != "resolver" && src.System != "authority") || ans.Status != "NOERROR" || len(ans.Values) != 1 {
			return errors.New("required DNS observation unavailable")
		}
		if !(ans.Name == a.Name && ans.Type == "A" && ans.Values[0] == a.Address || ans.Name == rev && ans.Type == "PTR" && ans.Values[0] == a.Name) {
			return errors.New("DNS answer differs")
		}
		seen[src.System+ans.Type] = true
	}
	if len(seen) != 4 {
		return errors.New("missing distinct DNS paths")
	}
	return nil
}
