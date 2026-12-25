// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// inUse names the addresses that a device has, was promised or could still get
// back. An expired lease counts, because its device may return.
func (s Snapshot) inUse(claims []Assignment) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	add := func(address, name string) {
		ip, err := netip.ParseAddr(address)
		if ip = ip.Unmap(); err == nil && out[ip] == "" {
			out[ip] = cmp.Or(strings.TrimSuffix(name, "."), "an unnamed device")
		}
	}
	for _, list := range [][]Assignment{s.Plan, claims, s.Network.Reservations} {
		for _, a := range list {
			add(a.Address, cmp.Or(a.Name, a.Device))
		}
	}
	for _, l := range s.Network.Leases {
		add(l.Address, l.Device)
	}
	if s.IPAM != nil {
		for _, o := range s.IPAM.Occupied {
			add(o.First, cmp.Or(o.Name, o.Object))
			add(o.Last, cmp.Or(o.Name, o.Object))
		}
	}
	return out
}

// Devices counts the addresses of a site that are in use.
func (s Snapshot) Devices(claims []Assignment) int { return len(s.inUse(claims)) }

// Hosts is the number of addresses that devices can have in a prefix.
func Hosts(prefix string) string {
	p, err := network(prefix)
	if err != nil {
		return ""
	}
	n := span(p)
	for _, e := range edges(p) {
		n.Sub(n, e.end)
		n.Add(n, e.lo)
	}
	return n.String()
}

// isEdge tells whether no device may have this address in a network.
func isEdge(p netip.Prefix, ip netip.Addr) bool {
	for _, e := range edges(p) {
		if at(p, e.lo) == ip {
			return true
		}
	}
	return false
}

// sharing returns the entries of one kind that share addresses with a prefix.
func (n Networks) sharing(domain string, p netip.Prefix, kind string) []netip.Prefix {
	var out []netip.Prefix
	for _, b := range n.above(domain, p) {
		if b.Kind == kind {
			out = append(out, b.prefix())
		}
	}
	for _, e := range n.inside(domain, p) {
		if e.b.Kind == kind {
			out = append(out, e.p)
		}
	}
	return out
}

// served returns the networks of the plan that share addresses with a prefix.
func (n Networks) served(domain string, p netip.Prefix) []netip.Prefix {
	return n.sharing(domain, p, Subnet)
}

// newlyKept returns the reserved space that a change adds over a prefix.
func (n Networks) newlyKept(after Networks, domain string, p netip.Prefix) []netip.Prefix {
	before := n.sharing(domain, p, KeptFree)
	return slices.DeleteFunc(after.sharing(domain, p, KeptFree), func(q netip.Prefix) bool { return slices.Contains(before, q) })
}

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

func some(list []string) string {
	const shown = 5
	if len(list) <= shown {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:shown], ", ") + fmt.Sprintf(" and %d others", len(list)-shown)
}

func prefixes(list []netip.Prefix) string {
	var out []string
	for _, p := range list {
		out = append(out, p.String())
	}
	return some(out)
}

// Concerns tells whether a change of the plan leaves a site with another network
// than the one it serves, or reserves space in it.
func (n Networks) Concerns(after Networks, s Scope) bool {
	p, err := network(s.Prefix)
	return err == nil && (n.redraws(after, s.Domain, p) || len(n.newlyKept(after, s.Domain, p)) > 0)
}

func (n Networks) redraws(after Networks, domain string, p netip.Prefix) bool {
	then := after.served(domain, p)
	return !slices.Equal(n.served(domain, p), then) && !slices.Equal(then, []netip.Prefix{p})
}

// Trouble tells what a change of the plan means for the devices of a site.
// blockers stop the change, and notes are for the approver. Without named, only
// the number of devices appears, for people who have no role at that site.
func (n Networks) Trouble(after Networks, s Snapshot, claims []Assignment, named bool) (blockers, notes []string) {
	if !n.Concerns(after, s.Scope) {
		return nil, nil
	}
	p, site := netip.MustParsePrefix(s.Scope.Prefix), "Site "+s.Scope.Site
	parts := after.served(s.Scope.Domain, p)
	used := s.inUse(claims)
	which := func(list []string) string {
		if !named {
			return ""
		}
		return ": " + some(list)
	}
	for _, q := range n.newlyKept(after, s.Scope.Domain, p) {
		var there []string
		for _, ip := range slices.SortedFunc(maps.Keys(used), netip.Addr.Compare) {
			if q.Contains(ip) && p.Contains(ip) {
				there = append(there, ip.String()+" ("+used[ip]+")")
			}
		}
		if len(there) > 0 {
			blockers = append(blockers, fmt.Sprintf("%s has %s in use in %s, which would be reserved%s.", site, count(len(there), "address", "addresses"), q, which(there)))
			continue
		}
		notes = append(notes, fmt.Sprintf("%s serves %s, and %s in it would be reserved. Its DHCP server does not know that, so check its pools.", site, p, q))
	}
	if !n.redraws(after, s.Scope.Domain, p) {
		return blockers, notes
	}
	if len(parts) == 0 {
		if len(used) == 0 {
			return append(blockers, fmt.Sprintf("%s still serves %s, although no device uses it. Remove that site from the configuration of zonectl first.", site, p)), notes
		}
		return append(blockers, fmt.Sprintf("%s serves %s, which would be in no network. It has %s in use.", site, p, count(len(used), "address", "addresses"))), notes
	}
	within := func(ip netip.Addr) int {
		return slices.IndexFunc(parts, func(q netip.Prefix) bool { return q.Contains(ip) })
	}
	var lost, edge []string
	for _, ip := range slices.SortedFunc(maps.Keys(used), netip.Addr.Compare) {
		i, label := within(ip), ip.String()+" ("+used[ip]+")"
		switch {
		case !p.Contains(ip):
		case i < 0:
			lost = append(lost, label)
		case isEdge(parts[i], ip):
			edge = append(edge, label)
		}
	}
	// The external plan can hold a range without naming each address in it.
	for _, q := range parts {
		for _, e := range edges(q) {
			ip := at(q, e.lo)
			if held, err := s.IPAM.blocks(ip); (held || err != nil) && used[ip] == "" && p.Contains(ip) {
				edge = append(edge, ip.String())
			}
		}
	}
	if len(lost) > 0 {
		blockers = append(blockers, fmt.Sprintf("%s has %s in use that would be in no network%s.", site, count(len(lost), "address", "addresses"), which(lost)))
	}
	if len(edge) > 0 {
		blockers = append(blockers, fmt.Sprintf("%s has %s in use that would become the first or last one of a network, which no device can have%s.", site, count(len(edge), "address", "addresses"), which(edge)))
	}
	if len(parts) == 1 && parts[0].Bits() < p.Bits() {
		return blockers, append(notes, fmt.Sprintf("%s serves only %s of %s. Enlarge the subnet at its DHCP server and in the site profile.", site, p, parts[0]))
	}
	notes = append(notes, fmt.Sprintf("%s serves %s as one network until someone changes its DHCP server and profile. zonectl does not change subnets there.", site, p))
	for _, pool := range s.Network.Pools {
		if lo, hi, err := PoolRange(pool); err == nil && within(lo) != within(hi) {
			notes = append(notes, fmt.Sprintf("Its pool %s crosses a new border. Each part needs a pool of its own.", pool))
		}
	}
	routers := servers(s.Network.Options["routers"])
	if len(routers) == 0 {
		return blockers, notes
	}
	var without []netip.Prefix
	for _, q := range parts {
		if !slices.ContainsFunc(routers, q.Contains) {
			without = append(without, q)
		}
	}
	if len(without) > 0 {
		notes = append(notes, fmt.Sprintf("Its clients use the router %s. These parts need their own: %s.", s.Network.Options["routers"], prefixes(without)))
	}
	return blockers, notes
}

// Mismatch compares the network that a site serves with the plan.
func (n Networks) Mismatch(s Scope) (problem, action string) {
	p, err := network(s.Prefix)
	if err != nil {
		return "", ""
	}
	if _, ok := n.get(s.Domain, netip.Prefix{}); !ok {
		return "The plan does not have the routing domain " + s.Domain + " of this site.", "Add the routing domain and " + s.Prefix + ", or correct the site profile."
	}
	parts := n.served(s.Domain, p)
	switch {
	case len(parts) == 0:
		return "The plan has no network " + s.Prefix + ", but this site serves it.", "Add it to the plan, or correct the site profile."
	case len(parts) == 1 && parts[0] == p:
		return "", ""
	case parts[0].Bits() < p.Bits():
		return "The plan has the network " + parts[0].String() + ", but this site serves only " + s.Prefix + ".", "Enlarge the subnet at the DHCP server and in the site profile, or correct the plan."
	}
	return "The plan divides " + s.Prefix + " into " + prefixes(parts) + ", but this site still serves it as one network.", "Divide the subnet at the DHCP server and set up a site for each part, or correct the plan."
}

// Fits tells what the plan says about giving a site the network target. held are
// the entries that open requests ask for.
func (n Networks) Fits(domain, target string, held []Block) (problem, note string) {
	q, err := network(target)
	if err != nil {
		return err.Error(), ""
	}
	for _, h := range held {
		if h.collides(Block{Domain: domain, Prefix: q.String(), Kind: Subnet}) && !(h.Kind == Subnet && h.prefix() == q) {
			return "An open request asks for the " + h.Kind + " " + h.Prefix + " here. Wait until it is decided.", ""
		}
	}
	for _, up := range n.above(domain, q) {
		if up.Kind == KeptFree || up.Kind == Subnet {
			return "The network plan has the " + up.Kind + " " + up.Prefix + " here.", ""
		}
	}
	in := n.inside(domain, q)
	switch {
	case len(in) == 1 && in[0].p == q && in[0].b.Kind == Subnet:
		return "", ""
	case len(in) > 0:
		return "The network plan already divides or reserves " + target + ".", ""
	}
	return "", "The network plan does not have " + target + " yet. Add it before the change."
}

// Overlap tells whether two prefixes share addresses.
func Overlap(a, b string) bool {
	p, e1 := network(a)
	q, e2 := network(b)
	return e1 == nil && e2 == nil && p.Overlaps(q)
}
