// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// RenumberSide is one network of a rehearsal: what its services show now, and
// zonectl's own changes there.
type RenumberSide struct {
	Snapshot
	Changes []Managed
}

// RenumberInput holds everything a rehearsal looks at. To is nil if no site
// serves the new network yet.
type RenumberInput struct {
	Target    string
	From      RenumberSide
	To        *RenumberSide
	Elsewhere []Snapshot // the last saved data of other sites
	Further   []Snapshot // records of the further zones of other sites, read now
	// Unsearched names zones in which nobody looked for the old network. Blind says
	// what else could not be searched, and why. That is a problem until it is solved.
	Unsearched, Blind []string
	// Allowed lists who may ask the resolver of the old site, if that is known.
	Allowed []string
	Hold    int64 // seconds that the old site keeps a released address
	Now     time.Time
}

// RenumberDevice is one device with a fixed address.
type RenumberDevice struct {
	Name, Device, Owner string
	From, To            string
	// State is waiting, moving or moved. A device has moved once nothing known
	// about it names the old network, neither a lease nor its name in DNS.
	State  string
	Change string `json:",omitempty"` // the change of zonectl that manages it
	Note   string `json:",omitempty"`
}

// RenumberRecord is one value in DNS that still names the old network.
type RenumberRecord struct {
	Site, Zone, Name, Type string
	TTL                    uint32
	From, To               string
	Note                   string `json:",omitempty"`
}
type RenumberStep struct{ When, What string }

// Renumbering is the result. Ready means that every device has a place in the
// new network and nothing known stands against the move.
type Renumbering struct {
	From, To string
	Checked  time.Time
	Ready    bool
	Problems []string
	Notes    []string
	Devices  []RenumberDevice
	Dynamic  int // devices that hold a lease here and have no fixed address
	Room     int // free pool addresses in the new network
	Records  []RenumberRecord
	Settings []string
	Steps    []RenumberStep
	// Leases counts the active leases that are left in the old network, and
	// LastLease is the end of the longest one.
	Leases    int
	LastLease *time.Time `json:",omitempty"`
	elsewhere int        // settings of other sites that name the old network
}

// shortTTL is a lifetime that makes caches follow a change quickly.
const shortTTL = 60

var (
	text4 = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?`)
	text6 = regexp.MustCompile(`[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:/[0-9]{1,3})?`)
)

// addresses finds every address in a list or text. Names between them do not
// matter.
func addresses(text string) (out []netip.Addr) {
	for _, pattern := range []*regexp.Regexp{text4, text6} {
		for _, word := range pattern.FindAllString(strings.ToLower(text), -1) {
			if ip, err := netip.ParseAddr(word); err == nil && !slices.Contains(out, ip.Unmap()) {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// namesNetwork tells whether a text contains an address or prefix within p.
func namesNetwork(text string, p netip.Prefix) bool {
	// An SPF record writes ip6: before the address, which looks like a part of it.
	pattern, text := text4, strings.ReplaceAll(strings.ToLower(text), "ip6:", " ")
	if p.Addr().Is6() {
		pattern = text6
	}
	for _, word := range pattern.FindAllString(text, -1) {
		if ip, err := netip.ParseAddr(word); err == nil && p.Contains(ip) {
			return true
		}
		if q, err := netip.ParsePrefix(word); err == nil && p.Overlaps(q) {
			return true
		}
	}
	return false
}

// Renumber rehearses giving the network of one site a new address range. It
// changes nothing and proves nothing about clients that it cannot see.
func Renumber(in RenumberInput) (Renumbering, error) {
	s := in.From
	p, err := network(s.Scope.Prefix)
	if err != nil {
		return Renumbering{}, err
	}
	q, err := network(in.Target)
	if err != nil {
		return Renumbering{}, err
	}
	if q.Addr().BitLen() != p.Addr().BitLen() || q.Overlaps(p) || len(edges(q)) == 0 {
		return Renumbering{}, errors.New("the new network must be of the same address family, apart from the old one and larger than a point-to-point link")
	}
	out := Renumbering{From: p.String(), To: q.String(), Checked: in.Now.UTC(), Problems: []string{}, Notes: []string{}, Devices: []RenumberDevice{}, Records: []RenumberRecord{}, Settings: []string{}, Steps: []RenumberStep{}}
	problem := func(format string, args ...any) { out.Problems = append(out.Problems, fmt.Sprintf(format, args...)) }
	out.Problems = append(out.Problems, in.Blind...)
	if in.To == nil {
		problem("No site of zonectl serves %s, so nothing is known about addresses in use there.", q)
	}
	r := rehearsal{in: in, p: p, q: q, places: map[netip.Addr]string{}}
	r.fixed(&out)
	r.count(&out)
	r.records(&out)
	r.settings(&out)
	r.timing(&out)
	if in.To != nil && out.Dynamic > out.Room {
		problem("%d devices without a fixed address need a lease, but the pools of the new network have %d free addresses.", out.Dynamic, out.Room)
	}
	for _, d := range out.Devices {
		if d.To == "" {
			problem("%s has no place in the new network.", cmp.Or(d.Name, d.Device))
		}
	}
	if len(in.Elsewhere) > 0 {
		oldest := slices.MinFunc(in.Elsewhere, func(a, b Snapshot) int { return a.Read().Compare(b.Read()) }).Read()
		out.Notes = append(out.Notes, fmt.Sprintf("The records and settings of %s come from their last saved data. The oldest is from %s.", count(len(in.Elsewhere), "other site", "other sites"), oldest.UTC().Format(time.RFC3339)))
	}
	out.Notes = append(out.Notes, "zonectl cannot see addresses in firewalls, routers, monitoring, DNS and DHCP servers without a site here, or in the settings of devices and programs. Check these yourself.")
	out.Ready = len(out.Problems) == 0
	return out, nil
}

type rehearsal struct {
	in     RenumberInput
	p, q   netip.Prefix
	places map[netip.Addr]string // old address to new one
}

// sites lists every site whose data takes part. The first ones were read now.
func (r rehearsal) sites() (all []Snapshot, live int) {
	all = []Snapshot{r.in.From.Snapshot}
	if r.in.To != nil {
		all = append(all, r.in.To.Snapshot)
	}
	all = append(all, r.in.Further...)
	return append(all, r.in.Elsewhere...), len(all)
}

func active(l Lease, now time.Time) bool { return l.State == 0 && l.End > now.Unix() }

// Open tells whether zonectl still holds the address of a change.
func (m Managed) Open() bool {
	return m.State != "retired" && m.State != "cancelled" && m.State != Superseded
}

func inPools(pools []string, ip netip.Addr) bool {
	return slices.ContainsFunc(pools, func(text string) bool {
		lo, hi, err := PoolRange(text)
		return err == nil && !ip.Less(lo) && !hi.Less(ip)
	})
}

// fixed lists every device with an address of its own and finds its new one. It
// keeps the last part of the address where it can.
func (r rehearsal) fixed(out *Renumbering) {
	s, now := r.in.From, r.in.Now
	byAddress := map[netip.Addr]*RenumberDevice{}
	add := func(a Assignment, change string) {
		ip, err := netip.ParseAddr(a.Address)
		if err != nil || !r.p.Contains(ip) {
			return
		}
		d := byAddress[ip]
		if d == nil {
			d = &RenumberDevice{From: a.Address, State: "waiting"}
			byAddress[ip] = d
		}
		if a.Device == OtherIdentifier {
			a.Device = "" // The same device can be known by another identifier.
		}
		if d.Device != "" && a.Device != "" && d.Device != a.Device {
			d.Note = "Also reserved or planned for " + a.Device + ". Settle that first."
			return
		}
		d.Name, d.Device, d.Owner, d.Change = cmp.Or(d.Name, a.Name), cmp.Or(d.Device, a.Device), cmp.Or(d.Owner, a.Owner), cmp.Or(d.Change, change)
	}
	for _, c := range s.Changes {
		if c.Open() {
			add(c.Plan.Claim, c.Plan.ID)
		}
	}
	for _, list := range [][]Assignment{s.Plan, s.Network.Reservations} {
		for _, a := range list {
			add(a, "")
		}
	}
	for ip, d := range byAddress {
		if d.Note != "" {
			out.Problems = append(out.Problems, d.From+" has two devices. "+d.Note)
		}
		d.From = ip.String()
		out.Devices = append(out.Devices, *d)
	}
	slices.Sort(out.Problems)
	slices.SortFunc(out.Devices, func(a, b RenumberDevice) int {
		return netip.MustParseAddr(a.From).Compare(netip.MustParseAddr(b.From))
	})
	// What the new network already holds, and for which device.
	holder := map[netip.Addr]string{}
	home := map[string]string{} // device to its address in the new network
	arrived := map[string]bool{}
	var pools []string
	if to := r.in.To; to != nil {
		pools = to.Network.Pools
		hold := func(a Assignment) {
			ip, err := netip.ParseAddr(a.Address)
			if err != nil {
				return
			}
			holder[ip] = cmp.Or(holder[ip], a.Device, "another device")
			if a.Device != "" && a.Device != OtherIdentifier && r.q.Contains(ip) {
				home[a.Device] = cmp.Or(home[a.Device], ip.String())
			}
		}
		for _, a := range to.Network.Reservations {
			hold(a)
		}
		for _, c := range to.Changes {
			if c.Open() {
				hold(c.Plan.Claim)
			}
		}
		for _, a := range to.Plan {
			hold(a)
		}
		for ip := range to.inUse(nil) {
			holder[ip] = cmp.Or(holder[ip], "another device")
		}
		for _, l := range to.leases() {
			if ip, err := netip.ParseAddr(l.Address); err == nil && active(l, now) {
				holder[ip] = cmp.Or(l.Device, holder[ip], "another device")
				arrived[l.Device] = true
			}
		}
	}
	here := map[string]bool{}
	for _, l := range s.leases() {
		if active(l, now) {
			here[l.Device] = true
		}
	}
	say := func(d *RenumberDevice, note string) { d.Note = strings.TrimSpace(d.Note + " " + note) }
	offset := func(ip netip.Addr) (netip.Addr, bool) {
		n := new(big.Int).Sub(integer(ip), integer(r.p.Addr()))
		if n.Cmp(span(r.q)) >= 0 {
			return netip.Addr{}, false
		}
		return at(r.q, n), true
	}
	usable := func(ip netip.Addr) bool {
		if r.in.To != nil {
			if held, err := r.in.To.IPAM.blocks(ip); held || err != nil {
				return false
			}
		}
		return !isEdge(r.q, ip) && !inPools(pools, ip)
	}
	taken := map[netip.Addr]bool{}
	for i := range out.Devices {
		d := &out.Devices[i]
		old, new := r.named(*d)
		if d.Device != "" && arrived[d.Device] || new {
			d.State = "moving"
			if !old && !(d.Device != "" && here[d.Device]) {
				d.State = "moved"
			}
		}
		// A device can have several addresses here. Only one of them moves to the
		// address that it already has there.
		if known, err := netip.ParseAddr(home[d.Device]); d.Device != "" && err == nil && !taken[known] {
			d.To = known.String()
			taken[known] = true
			continue
		}
		ip, ok := offset(netip.MustParseAddr(d.From))
		switch who := holder[ip]; {
		case !ok:
			say(d, "The new network is smaller, so this device gets another last part.")
		case who != "" && who != d.Device || taken[ip]:
			say(d, ip.String()+" is in use there by "+cmp.Or(who, "another device")+".")
		case !usable(ip):
			say(d, ip.String()+" is in a pool, reserved or cannot be given to a device.")
		default:
			d.To = ip.String()
			taken[ip] = true
		}
	}
	// Everyone else gets the lowest address that is left.
	next := r.q.Addr()
	for i := range out.Devices {
		d := &out.Devices[i]
		if d.To == "" {
			for tries := 0; r.q.Contains(next) && tries < 1<<17; tries++ {
				if holder[next] == "" && !taken[next] && usable(next) {
					break
				}
				next = next.Next()
			}
			if r.q.Contains(next) && holder[next] == "" && !taken[next] && usable(next) {
				d.To = next.String()
				taken[next] = true
			}
		}
		r.places[netip.MustParseAddr(d.From)] = d.To
	}
}

// named tells whether the services still tie a device to its old address, and
// whether they already give its name an address in the new network.
func (r rehearsal) named(d RenumberDevice) (old, new bool) {
	sites, live := r.sites()
	back, _ := dns.ReverseAddr(d.From)
	for _, a := range r.in.From.Network.Reservations {
		old = old || a.Address == d.From
	}
	for _, s := range sites[:live] {
		for _, rec := range s.Records {
			old = old || rec.Type == "PTR" && rec.Name == back
			if d.Name == "" || rec.Name != d.Name || rec.Type != "A" && rec.Type != "AAAA" {
				continue
			}
			for _, v := range rec.Values {
				if ip, err := netip.ParseAddr(v); err == nil {
					old, new = old || r.p.Contains(ip), new || r.q.Contains(ip)
				}
			}
		}
	}
	return old, new
}

// count looks at the devices that only have a lease.
func (r rehearsal) count(out *Renumbering) {
	now := r.in.Now
	fixed := map[string]bool{}
	for _, d := range out.Devices {
		fixed[d.Device] = true
	}
	var last int64
	for _, l := range r.in.From.leases() {
		if !active(l, now) {
			continue
		}
		out.Leases++
		last = max(last, l.End)
		if l.Device == "" || !fixed[l.Device] {
			out.Dynamic++
		}
	}
	if last > 0 {
		end := time.Unix(last, 0).UTC()
		out.LastLease = &end
	}
	if r.in.To != nil {
		size, leased := r.in.To.Network.PoolUse(now)
		out.Room = size - leased
	}
}

// records lists every value in DNS that names the old network, in the zones of
// this site and in those of the others.
func (r rehearsal) records(out *Renumbering) {
	seen := map[string]bool{}
	sites, live := r.sites()
	for i, s := range sites {
		for _, rec := range s.Records {
			add := func(from, to, note string) {
				key := rec.Zone + " " + rec.Name + " " + rec.Type + " " + from
				if seen[key] {
					return
				}
				seen[key] = true
				if i >= live {
					note = strings.TrimSpace(note + " Seen in the last saved data of site " + s.Scope.Site + ".")
				}
				out.Records = append(out.Records, RenumberRecord{s.Scope.Site, rec.Zone, rec.Name, rec.Type, rec.TTL, from, to, note})
			}
			place := func(address string) (string, string) {
				ip, err := netip.ParseAddr(address)
				if err != nil {
					return "", ""
				}
				switch to, known := r.places[ip]; {
				case to != "":
					return to, ""
				case known:
					return "", "Its device has no place in the new network yet."
				}
				return "", "No planned device has this address. Decide what it is for."
			}
			values := slices.Concat(rec.Values, rec.Disabled)
			switch rec.Type {
			case "A", "AAAA":
				for _, v := range values {
					if ip, err := netip.ParseAddr(v); err == nil && r.p.Contains(ip) {
						to, note := place(v)
						add(v, to, note)
					}
				}
			case "PTR":
				address := ReverseAddress(rec.Name)
				ip, err := netip.ParseAddr(address)
				if err != nil || !r.p.Contains(ip) {
					continue
				}
				to, note := place(address)
				if to != "" {
					name, _ := dns.ReverseAddr(to)
					to = name + " " + strings.Join(values, " ")
				}
				add(strings.Join(values, " "), to, note)
			default:
				for _, v := range values {
					if namesNetwork(v, r.p) {
						add(v, "", "This text names the old network. Rewrite it by hand.")
					}
				}
			}
		}
	}
	slices.SortStableFunc(out.Records, func(a, b RenumberRecord) int {
		return cmp.Or(cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type), cmp.Compare(a.From, b.From))
	})
}

// settings finds everything in the DHCP servers that names an address of the old
// network: options, options of client classes, and relays. It also looks at who
// may ask the resolver.
func (r rehearsal) settings(out *Renumbering) {
	sites, _ := r.sites()
	seen := map[string]bool{}
	say := func(i int, text string) {
		if !seen[text] {
			seen[text] = true
			out.Settings = append(out.Settings, text)
			if i > 0 {
				// The options of the old network itself disappear with it.
				out.elsewhere++
			}
		}
	}
	for i, s := range sites {
		options := func(who string, list map[string]string) {
			for name, value := range list {
				for _, ip := range addresses(value) {
					if !r.p.Contains(ip) {
						continue
					}
					text := fmt.Sprintf("%s get %s %s.", who, name, ip)
					switch to := r.places[ip]; {
					case to != "":
						text += " Change it to " + to + "."
					case name == "routers" && i == 0:
						text += " The new network needs a router address of its own."
					default:
						text += " No planned device has this address, so decide what replaces it."
					}
					say(i, text)
				}
			}
		}
		clients := "Clients of site " + s.Scope.Site
		options(clients, s.Network.Options)
		for _, c := range s.Network.Classes {
			options(clients+" in the class "+c.Name, c.Options)
		}
		for _, relay := range s.Network.Relays {
			if ip, err := netip.ParseAddr(relay); err == nil && r.p.Contains(ip) {
				say(i, fmt.Sprintf("Clients of site %s reach the DHCP server through the relay %s. The new network needs a relay address of its own, and the DHCP server must know it.", s.Scope.Site, ip))
			}
		}
	}
	if len(r.in.Allowed) > 0 {
		allowed := false
		for _, text := range r.in.Allowed {
			q, err := netip.ParsePrefix(text)
			if ip, e := netip.ParseAddr(text); err != nil && e == nil {
				q, err = netip.PrefixFrom(ip, ip.BitLen()), nil
			}
			if err != nil {
				continue
			}
			allowed = allowed || q.Contains(r.q.Addr()) && q.Bits() <= r.q.Bits()
			if r.p.Contains(q.Addr()) && q.Bits() >= r.p.Bits() {
				say(0, fmt.Sprintf("The resolver of site %s answers clients from %s. Take that away once the old network is gone.", r.in.From.Scope.Site, q))
			}
		}
		if !allowed {
			say(0, fmt.Sprintf("The resolver of site %s does not answer clients from %s yet. Allow that network before the change.", r.in.From.Scope.Site, r.q))
		}
	}
	slices.Sort(out.Settings)
}

func seconds(n int64) string {
	switch {
	case n <= 0 || n >= noLeaseEnd:
		return "an unknown time"
	case n >= 2*3600 && n%3600 == 0:
		return fmt.Sprintf("%d hours", n/3600)
	case n >= 120 && n%60 == 0:
		return fmt.Sprintf("%d minutes", n/60)
	}
	return fmt.Sprintf("%d seconds", n)
}

// timing says in which order to work and how long clients can keep the old
// values.
func (r rehearsal) timing(out *Renumbering) {
	s := r.in.From
	var longest uint32
	managed := 0
	for _, rec := range out.Records {
		longest = max(longest, rec.TTL)
	}
	for _, d := range out.Devices {
		if d.Change != "" && d.State != "moved" {
			managed++
		}
	}
	lease, renew := int64(s.Network.Lifetime), int64(s.Network.Renew)
	if renew <= 0 || renew > lease {
		renew = lease / 2
	}
	add := func(when, what string) { out.Steps = append(out.Steps, RenumberStep{when, what}) }
	waiting := 0
	for _, d := range out.Devices {
		if d.State != "moved" {
			waiting++
		}
	}
	if len(out.Records) == 0 && out.Leases == 0 && out.elsewhere == 0 && waiting == 0 {
		if len(r.in.Blind) > 0 {
			add("Now", "Every device has moved, and nothing that zonectl could search names "+out.From+" any more. But it could not search everything, as the problems say. Keep the old network until they are solved, then rehearse again.")
			return
		}
		if zones := r.in.Unsearched; len(zones) > 0 {
			add("Now", "Every device has moved, and nothing that zonectl could search names "+out.From+" any more. Look through these zones yourself, because it could not search them: "+some5(zones)+". Then remove the old network from the router, the DHCP server and the plan.")
			return
		}
		add("Now", "Every device has moved, and no active lease, record or setting of another site names "+out.From+" any more. Remove the old network from the router, the DHCP server and the plan.")
		return
	}
	if longest > shortTTL {
		add("At least "+seconds(int64(longest))+" before", fmt.Sprintf("Lower the lifetime of the records below to %d seconds. Caches can keep an answer for up to %s now.", shortTTL, seconds(int64(longest))))
	}
	add("Before the change", fmt.Sprintf("Serve %s beside %s on the same VLAN, with a router address, a pool for %d devices and the reservations below.", out.To, out.From, out.Dynamic))
	add("The change", "Remove the pools and reservations of "+out.From+" at the DHCP server. A device that renews is then refused and asks for a new address. That happens within "+seconds(renew)+" for most devices, and within "+seconds(lease)+" for one that could not reach the server.")
	add("As each device moves", "Change its records. Until then its name leads to the old address, and caches can keep that answer for up to "+seconds(min(int64(longest), shortTTL))+" once the lifetime is lowered.")
	add("No earlier than "+seconds(lease)+" after the change", "Rehearse again. Remove the old network when every device has moved and no lease, record or setting names it any more.")
	if managed > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("zonectl manages %d of these devices. Retire each one here, then request it at the new site. zonectl releases a device only when its lease and all cached answers have ended. That takes up to %s here, and the name has no address until then.", managed, seconds(max(lease, int64(longest))+r.in.Hold)))
	}
	if slices.ContainsFunc(s.Network.Leases, func(l Lease) bool { return active(l, r.in.Now) && l.End >= noLeaseEnd }) {
		out.Notes = append(out.Notes, "The DHCP server names no end for some leases. Restart those devices, or renew their address by hand.")
	}
	// Devices renew at the address with which the server names itself.
	if r.in.To != nil {
		if id, err := netip.ParseAddr(r.in.To.Network.Options["dhcp-server-identifier"]); err != nil || !r.q.Contains(id) {
			out.Notes = append(out.Notes, fmt.Sprintf("Devices renew at the DHCP server's own address. If that lies in %s, give the server an address in %s and name it there with the option dhcp-server-identifier. Otherwise devices without a route to it lose their lease for a moment again and again.", r.p, r.q))
		}
	}
}

// noLeaseEnd marks a lease for which the server gave no end.
const noLeaseEnd = 1<<32 - 1
