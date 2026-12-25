// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// MoreZone is a further zone of a site, beside the two that hold the names of its
// devices. Its records, validation values and signing keys change in the same way.
type MoreZone struct {
	Name string
	// ID names the zone in a cloud account.
	ID string `json:",omitempty"`
	// Public tells whether the internet sees this zone. Without it, the zone is like
	// those of the site.
	Public *bool `json:",omitempty"`
	// Servers answer for this zone, if others do than for the site.
	Servers []string `json:",omitempty"`
	// Resolver is asked for this zone in place of the resolver of the site. The word
	// none leaves this check out, for example if clients here see another version of
	// the zone.
	Resolver string `json:",omitempty"`
}

const (
	maxZones   = 50
	noResolver = "none"
	zoneReads  = 4 // how many further zones are read at once
)

func (c Config) validateZones() error {
	if len(c.Zones) == 0 {
		return nil
	}
	if len(c.Zones) > maxZones {
		return errors.New("a site can have up to 50 further zones")
	}
	if c.Windows != nil && c.Windows.DNS {
		return errors.New("further zones need PowerDNS, BIND 9 or a cloud DNS account")
	}
	seen := map[string]bool{c.Scope.Zone: true, c.Scope.Reverse: true, c.Policy: true}
	for _, z := range c.Zones {
		if _, ok := dns.IsDomainName(z.Name); !ok || z.Name == "." || !strings.HasSuffix(z.Name, ".") || ddi.CanonicalName(z.Name) != z.Name || strings.ContainsAny(z.Name, `\* `) || seen[z.Name] {
			return errors.New("Zones names each further zone once and in full, in small letters and with a dot at the end, such as example.com. The two zones of the site and its Policy do not belong there")
		}
		seen[z.Name] = true
		if (z.ID != "") != (c.Cloud != nil) {
			return errors.New("the further zone " + z.Name + " needs an ID at a cloud provider, and none anywhere else")
		}
		if c.Cloud != nil {
			account, _, _ := c.cloudZone(z.Name)
			account.Forward = z.ID
			if err := account.validate(); err != nil || z.ID == c.Cloud.Forward {
				return errors.New("the further zone " + z.Name + " needs an ID of its own. " + errText(err))
			}
		}
		if len(z.Servers) > 8 || z.Servers != nil && endpoints(z.Servers...) != nil {
			return errors.New("Servers of " + z.Name + " lists up to 8 addresses with a port, such as 198.51.100.1:53")
		}
		if at, err := netip.ParseAddrPort(z.Resolver); z.Resolver != "" && z.Resolver != noResolver && (err != nil || at.Port() == 0 || at.Addr().Zone() != "" || slices.Contains(z.Servers, z.Resolver) || z.Resolver == c.Authority) {
			return errors.New("Resolver of " + z.Name + " is the address and port of another resolver, or the word none")
		}
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return "It is the forward zone of the site."
	}
	return ddi.Sentence(err.Error())
}

func (c Config) more(zone string) *MoreZone {
	i := slices.IndexFunc(c.Zones, func(z MoreZone) bool { return z.Name == zone })
	if i < 0 {
		return nil
	}
	return &c.Zones[i]
}

// MoreNames lists the further zones.
func (c Config) MoreNames() []string {
	out := []string{}
	for _, z := range c.Zones {
		out = append(out, z.Name)
	}
	return out
}

// Holds tells whether this site looks after a zone of names.
func (c Config) Holds(zone string) bool { return c.holds(zone) && zone != c.Policy }

// ZoneOf returns the closest zone of this site that holds a name.
func (c Config) ZoneOf(name string) string {
	zone := c.named(name)
	if dns.IsSubDomain(c.Scope.Reverse, name) && dns.CountLabel(c.Scope.Reverse) > dns.CountLabel(zone) {
		return c.Scope.Reverse
	}
	return zone
}

// named returns the closest zone of names that a name belongs to. It is empty for
// names of others and for the reverse zone.
func (c Config) named(name string) string {
	best := ""
	for _, z := range append([]string{c.Scope.Zone}, c.MoreNames()...) {
		if dns.IsSubDomain(z, name) && dns.CountLabel(z) > dns.CountLabel(best) {
			best = z
		}
	}
	return best
}

// cloudZone returns the account as it applies to one zone. Private zones are apart
// from public ones at some providers.
func (c Config) cloudZone(name string) (Cloud, cloudZone, error) {
	account := *c.Cloud
	if z := c.more(name); z != nil {
		if z.Public != nil {
			account.Private = !*z.Public
		}
		return account, cloudZone{z.ID, name}, nil
	}
	z, err := account.zone(c.Scope, name)
	return account, z, err
}

// OpenZones lists the further zones that the internet sees, as far as this program
// knows.
func (c Config) OpenZones() map[string]bool {
	out := map[string]bool{}
	for _, z := range c.Zones {
		out[z.Name] = z.Public != nil && *z.Public || z.Public == nil && c.Public()
	}
	return out
}

// Server is one server that is asked about a zone. Role is authority, secondary or
// resolver.
type Server struct{ Role, Address string }

// Servers lists who is asked about a zone: every authoritative server, and then
// the resolver, unless the configuration leaves it out.
func (c Config) Servers(zone string) []Server {
	out := []Server{{"authority", c.Authority}}
	if c.Secondary != "" {
		out = append(out, Server{"secondary", c.Secondary})
	}
	resolver := c.Resolver
	if z := c.more(zone); z != nil {
		if len(z.Servers) > 0 {
			out = nil
			for _, a := range z.Servers {
				out = append(out, Server{"authority", a})
			}
		}
		if z.Resolver != "" {
			resolver = z.Resolver
		}
	}
	if resolver != noResolver {
		out = append(out, Server{"resolver", resolver})
	}
	return out
}

// recurses tells whether a server is asked as clients ask their resolver.
func (c Config) recurses(server string) bool {
	return server == c.Resolver || slices.ContainsFunc(c.Zones, func(z MoreZone) bool { return z.Resolver == server })
}

// MoreRecords reads the further zones. One that cannot be read has a problem
// instead, and all others stay usable.
func (c Config) MoreRecords(ctx context.Context) ([]ddi.Record, map[string]string) {
	lists := make([][]ddi.Record, len(c.Zones))
	problems := map[string]string{}
	var mu sync.Mutex
	var wait sync.WaitGroup
	slots := make(chan struct{}, zoneReads)
	for i, z := range c.Zones {
		wait.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			list, err := c.ReadZone(ctx, z.Name)
			if err != nil {
				mu.Lock()
				problems[z.Name] = err.Error()
				mu.Unlock()
				return
			}
			for n := range list {
				list[n].Zone, list[n].Values = z.Name, shared(list[n])
			}
			lists[i] = ddi.SameSpelling(list)
		})
	}
	wait.Wait()
	return slices.Concat(lists...), problems
}
