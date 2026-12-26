// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// An explanation of a device tells which address it has or gets, and where the
// address, the times and every option come from.

// DHCPOption is one option as the DHCP server is configured to give it. Note says
// what its data alone does not.
type DHCPOption struct {
	Name, Data, Note string
	Classes          []string // only devices of these classes get it
	Never            bool     // no device gets it, whatever another level says
}

// DHCPLevel is one place where a DHCP server keeps options. Kind is reservation,
// pool, subnet, network, class or general, and Name tells which one.
type DHCPLevel struct {
	Kind, Name string
	Options    []DHCPOption
	// Device is whom a reservation is for. One without an address has options only.
	Device string
}

// Given is all that a DHCP server gives to the devices of one subnet.
type Given struct {
	Network DHCP // with its leases
	Levels  []DHCPLevel
	// General holds the times that come from the whole server and not from the
	// subnet.
	General map[string]string
}

// DeviceLook is what the explanation of a device rests on.
type DeviceLook struct {
	Scope   Scope
	Given   Given
	Job     *Plan          // the open change of this device, if it has one
	Changes []RecordChange // of the settings
	Records []Record
	Unread  string       // why the zones could not be read
	Partly  string       // further zones that could not be read
	Plan    []Assignment // the last saved address plan, and its time
	Saved   time.Time
}

// Find reads what a person typed: an identifier, an address or a name. Either
// result can be empty, but not both.
func (l DeviceLook) Find(asked string) (device, address string, err error) {
	d := l.Given.Network
	id, noID := l.Scope.Identifier(asked)
	// A short name such as facade can also be read as an identifier.
	if noID == nil && strings.Contains(asked, ":") {
		return id, l.home(id), nil
	}
	at := []string{}
	if ip, err := netip.ParseAddr(asked); err == nil {
		at = append(at, ip.Unmap().String())
	} else {
		name, err := FullName(asked, l.Scope.Zone)
		if err != nil {
			return "", "", err
		}
		for _, r := range d.Reservations {
			if full, e := FullName(r.Name, l.Scope.Zone); e == nil && full == name {
				at = append(at, r.Address)
			}
		}
		for _, r := range l.Records {
			if (r.Type == "A" || r.Type == "AAAA") && CanonicalName(r.Name) == name {
				at = append(at, r.Values...)
			}
		}
	}
	for _, a := range at {
		for _, r := range d.Reservations {
			if r.Address == a && r.Device != OtherIdentifier {
				return r.Device, a, nil
			}
		}
		for _, x := range d.Leases {
			if x.Address == a && x.Device != "" {
				device = cmp.Or(device, x.Device)
			}
		}
		if device != "" {
			return device, a, nil
		}
	}
	switch {
	case len(at) == 0 && noID == nil:
		return id, l.home(id), nil
	case len(at) == 0:
		return "", "", errors.New("no reservation and no address record of this site has the name " + asked)
	}
	return "", at[0], nil
}

// home returns the address that is reserved for a device.
func (l DeviceLook) home(device string) string {
	for _, r := range l.Given.Network.Reservations {
		if r.Device == device && r.Address != NoAddress {
			return r.Address
		}
	}
	return ""
}

func asked(changes []RecordChange, name, typ string) string {
	return Look{Changes: changes}.reason(name, typ)
}

// Explain works through the parts in the order in which Kea decides.
func (l DeviceLook) Explain(typed string, now time.Time) (Explained, error) {
	d := l.Given.Network
	out := Explained{Name: typed, Type: DHCPType, Checked: now.UTC(), Steps: []ExplainStep{}}
	step := func(part, format string, a ...any) {
		out.Steps = append(out.Steps, ExplainStep{part, oneDot(fmt.Sprintf(format, a...))})
	}
	device, address, err := l.Find(typed)
	if err != nil {
		return out, err
	}
	prefix, err := netip.ParsePrefix(l.Scope.Prefix)
	if err != nil {
		return out, err
	}
	in := func(list []string, a string) string {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return ""
		}
		for _, p := range list {
			if inPools([]string{p}, ip) {
				return p
			}
		}
		return ""
	}
	if ip, err := netip.ParseAddr(address); err == nil && !prefix.Contains(ip) {
		out.Result = address + " is not in " + l.Scope.Prefix + ", the subnet of this site."
		step("Subnet", "Ask at the site to which %s belongs.", address)
		return out, nil
	}
	ways := "for requests from the network itself"
	if len(d.Relays) > 0 {
		ways = "for requests that arrive through the relay " + strings.Join(d.Relays, " or ")
	}
	step("Subnet", "The DHCP server gives out %s at site %s, %s.", l.Scope.Prefix, l.Scope.Site, ways)
	if d.Shared != "" {
		step("Subnet", "The subnet belongs to the shared network %s. A device without a fixed address can also get one of another subnet there.", d.Shared)
	}
	var lease, old *Lease
	home := l.home(device)
	for i, x := range d.Leases {
		switch {
		case device == "" && x.Address != address, device != "" && x.Device != device:
		case active(x, now):
			// The address that somebody asked for comes first.
			if lease == nil || x.Address == address {
				lease = &d.Leases[i]
			}
		case old == nil || x.End > old.End:
			old = &d.Leases[i]
		}
	}
	who := cmp.Or(device, "This device")
	until := func(x *Lease) string { return time.Unix(x.End, 0).UTC().Format(time.RFC3339) }
	at := address
	switch {
	case device == "":
		out.Result = "No device has " + address + " now, and it is reserved for none."
	case lease != nil && lease.Address == home:
		at = home
		out.Result = who + " has " + home + " until " + until(lease) + ". The address is reserved for it."
	case lease != nil && home != "":
		at = lease.Address
		out.Result = who + " still has " + at + " until " + until(lease) + ". It moves to " + home + ", which is reserved for it, when it renews."
	case lease != nil:
		at = lease.Address
		if p := in(d.Pools, at); p != "" {
			out.Result = who + " has " + at + " until " + until(lease) + ". No address is reserved for it, so it got a free one of the pool " + p + "."
		} else {
			out.Result = who + " has " + at + " until " + until(lease) + ". No pool holds this address any more, so it gets another one when it renews."
		}
	case home != "":
		at = home
		out.Result = who + " has no address now. When it asks, it gets " + home + ", which is reserved for it."
	case len(d.Pools) > 0:
		at = ""
		out.Result = who + " has no address in this subnet, and none is reserved for it. When it asks, it gets a free one of a pool."
	default:
		at = ""
		out.Result = who + " has no address in this subnet, and it gets none. None is reserved for it, and the subnet has no pool."
	}
	if home != "" {
		by := "The reservation was not made by an open change here."
		if l.Job != nil && l.Job.Claim.Address == home {
			by = l.Job.Requester + " asked for it with " + l.Job.ID + ": " + l.Job.Reason + "."
		}
		step("Address", "%s is reserved for %s. %s", home, who, by)
	} else if at != "" || device != "" {
		pools := strings.Join(d.Pools, ", ")
		switch p := in(d.Pools, at); {
		case p != "":
			step("Address", "%s belongs to the pool %s, from which any device can get an address.%s", at, p, asked(l.Changes, PoolName+"."+DHCPZone, DHCPType))
		case pools == "":
			step("Address", "The subnet has no pool. Only devices with a fixed address get one.")
		case at == "":
			step("Address", "The pools of the subnet are %s.%s", pools, asked(l.Changes, PoolName+"."+DHCPZone, DHCPType))
		default:
			step("Address", "%s belongs to no pool, so no device gets it without a reservation. The pools are %s.", at, pools)
		}
	}
	switch {
	case lease != nil:
		step("Lease", "The server recorded this lease at %s for %s. An early renewal can keep the same expiry.", time.Unix(lease.Start, 0).UTC().Format(time.RFC3339), seconds(lease.End-lease.Start))
		for _, c := range slices.Backward(l.Changes) {
			if c.Live() && c.Published != nil && c.Published.Unix() > lease.Start && slices.ContainsFunc(c.Sets, isDHCP) {
				step("Lease", "%s changed the DHCP settings at %s, after that. Until the device renews, it can still have the earlier ones.", c.ID, c.Published.UTC().Format(time.RFC3339))
				break
			}
		}
	case old != nil && old.State == 1:
		step("Lease", "Somebody already used %s when the DHCP server gave it to the device, so the device declined it. Find the other device first.", old.Address)
	case old != nil:
		step("Lease", "The last lease was for %s and ended at %s.", old.Address, until(old))
	default:
		step("Lease", "The DHCP server knows no lease.")
	}
	l.times(step)
	l.options(device, at, home, step)
	for _, text := range d.Restricts {
		step("Limit", "%s", Sentence(text))
	}
	l.names(cmp.Or(at, home), step)
	l.plan(device, cmp.Or(home, at), step)
	return out, nil
}

// plan compares the address with the saved address plan, which the DHCP server does
// not know. A device from a pool needs no place there.
func (l DeviceLook) plan(device, at string, step func(string, string, ...any)) {
	for _, a := range l.Plan {
		owner := ""
		if a.Owner != "" {
			owner = " Its owner there is " + a.Owner + "."
		}
		switch mine := a.Device == device && device != ""; {
		case mine && a.Address == at:
			step("Plan", "%s has the same address for it.%s", planOf(l.Saved), owner)
		case mine:
			step("Plan", "%s has %s for it, so the plan and the DHCP server disagree. Decide with the owner which one is right.%s", planOf(l.Saved), a.Address, owner)
		case a.Address == at && at != "":
			step("Plan", "%s has %s for another device, %s %s.%s", planOf(l.Saved), at, a.Name, a.Device, owner)
		}
	}
}

func (l DeviceLook) times(step func(string, string, ...any)) {
	d := l.Given.Network
	for _, x := range []struct {
		name string
		n    int
		what string
	}{
		{"lease-time", d.Lifetime, "The configured lease duration is %s."},
		{"renew-time", d.Renew, "The configured renewal timer is %s."},
		{"rebind-time", d.Rebind, "The configured rebinding timer is %s."},
	} {
		if x.n == 0 {
			continue
		}
		from := " This comes from the subnet."
		if l.Given.General[x.name] == strconv.Itoa(x.n) {
			from = " This comes from the general settings."
		}
		if by := asked(l.Changes, x.name+"."+DHCPZone, DHCPType); by != "" && !strings.Contains(from, "general") {
			from += by
		}
		step("Times", x.what+"%s", seconds(int64(x.n)), from)
	}
}

// options names the level that decides about each option. A reservation comes
// first, then the pool, the subnet, the shared network, the classes of the device
// and at last the general settings.
func (l DeviceLook) options(device, at, home string, step func(string, string, ...any)) {
	type source struct {
		DHCPLevel
		DHCPOption
	}
	ip, _ := netip.ParseAddr(at)
	found := map[string][]source{}
	var names []string
	for _, kind := range []string{"reservation", "pool", "subnet", "network", "class", "general"} {
		for _, x := range l.Given.Levels {
			mine := x.Name != "" && x.Name == home && at == home || x.Name == "" && x.Device != "" && x.Device == device
			if x.Kind != kind || kind == "reservation" && !mine || kind == "pool" && !inPools([]string{x.Name}, ip) {
				continue
			}
			for _, o := range x.Options {
				if found[o.Name] == nil {
					names = append(names, o.Name)
				}
				found[o.Name] = append(found[o.Name], source{x, o})
			}
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if slices.ContainsFunc(found[name], func(s source) bool { return s.Never && s.Kind != "class" && len(s.Classes) == 0 }) {
			step("Options", "%s: the DHCP server is told never to send it.", name)
			continue
		}
		var classes []string
		text := ""
		for _, s := range found[name] {
			if s.Kind == "class" {
				s.Classes = []string{s.DHCPLevel.Name}
			}
			if len(s.Classes) > 0 {
				gets := received(name, s.Data)
				if s.Never {
					gets = "none"
				}
				classes = append(classes, strings.Join(s.Classes, " or ")+" gets "+gets)
				continue
			}
			text = received(name, s.Data) + ", from " + map[string]string{"reservation": "the reservation", "pool": "the pool " + s.DHCPLevel.Name, "subnet": "the subnet", "network": "the shared network " + s.DHCPLevel.Name, "general": "the general settings"}[s.Kind]
			if s.Note != "" {
				text += " (" + s.Note + ")"
			}
			text += "."
			if s.Kind == "subnet" {
				text += asked(l.Changes, name+"."+DHCPZone, DHCPType)
			}
			break
		}
		if len(classes) > 0 {
			text = strings.TrimSpace(text + " A class can decide instead. " + strings.Join(classes, ", ") + ". zonectl does not know to which classes the device belongs.")
		}
		step("Options", "%s: %s", name, text)
	}
	if len(names) == 0 {
		step("Options", "The DHCP server gives no options.")
	}
}

func (l DeviceLook) names(at string, step func(string, string, ...any)) {
	if at == "" {
		return
	}
	if l.Unread != "" {
		step("Names", "The zones could not be read. %s", l.Unread)
		return
	}
	var forward, reverse []string
	for _, r := range l.Records {
		switch {
		case (r.Type == "A" || r.Type == "AAAA") && slices.Contains(r.Values, at):
			forward = append(forward, Readable(r.Name))
		case r.Type == "PTR" && ReverseAddress(r.Name) == at:
			reverse = append(reverse, r.Values...)
		}
	}
	say := func(list []string, none string) string {
		if len(list) == 0 {
			return none
		}
		return some5(list)
	}
	step("Names", "Names that lead to %s: %s. Its reverse name: %s.", at, say(forward, "none"), say(reverse, "none"))
	if l.Partly != "" {
		step("Names", "More names can stand in %s, which cannot be read now.", l.Partly)
	}
}

// received is what the device sees of an option. Kea keeps a comma inside a text
// with a backslash, and does not send that.
func received(name, data string) string {
	if slices.Contains(textOptions, name) {
		return strings.ReplaceAll(data, `\,`, ",")
	}
	return data
}
