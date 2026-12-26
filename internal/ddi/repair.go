// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const maxRepairs = 100

// Repair is a proposal to make the plan and the services agree on one device.
// It is a preview. zonectl never applies it, and a person must decide which
// side is right.
type Repair struct {
	Name, Device, Keep, Address string // Keep is plan or device
	Steps                       []Step
	// Blocked says why this side cannot be proposed.
	Blocked string `json:",omitempty"`
}

// Repairs proposes changes for devices whose services disagree with the plan.
// Without fresh and complete observations there is nothing safe to propose.
func (s Snapshot) Repairs(now time.Time) []Repair {
	if !s.Complete(now) {
		return []Repair{}
	}
	return s.repairs(s.index(), now)
}

func (s Snapshot) repairs(x index, now time.Time) []Repair {
	out := []Repair{}
	for _, a := range s.Plan {
		if len(out) >= maxRepairs {
			break
		}
		used := x.usedBy(a, now)
		plan := s.repair(x, a, a.Address, used)
		if len(plan.Steps) == 0 && plan.Blocked == "" {
			continue
		}
		plan.Keep = "plan"
		out = append(out, plan)
		if len(used) == 1 && used[0] != a.Address {
			device := s.repair(x, a, used[0], used)
			device.Keep = "device"
			out = append(out, device)
		}
	}
	return out
}

// index finds what a snapshot holds about one device without reading all of it
// each time. A large subnet has as many devices as records.
type index struct {
	names            map[string][]Record // every record of a name
	points           map[string][]string // names with a record for an address
	planned          map[string][]Assignment
	reservedAt, kept map[string][]Assignment // by address and by device
	leasedAt, leased map[string][]Lease      // by address and by device
	answers          map[[2]string][]Answer
}

func (s Snapshot) index() index {
	x := index{map[string][]Record{}, map[string][]string{}, map[string][]Assignment{}, map[string][]Assignment{}, map[string][]Assignment{}, map[string][]Lease{}, map[string][]Lease{}, map[[2]string][]Answer{}}
	for _, r := range s.Records {
		x.names[r.Name] = append(x.names[r.Name], r)
		if r.Type == "A" || r.Type == "AAAA" {
			for _, v := range r.Values {
				x.points[v] = append(x.points[v], r.Name)
			}
		}
	}
	for _, a := range s.Plan {
		x.planned[a.Address] = append(x.planned[a.Address], a)
	}
	for _, a := range s.Network.Reservations {
		x.reservedAt[a.Address] = append(x.reservedAt[a.Address], a)
		x.kept[a.Device] = append(x.kept[a.Device], a)
	}
	for _, l := range s.Network.Leases {
		x.leasedAt[l.Address] = append(x.leasedAt[l.Address], l)
		x.leased[l.Device] = append(x.leased[l.Device], l)
	}
	for _, a := range s.Answers {
		x.answers[[2]string{a.Name, a.Type}] = append(x.answers[[2]string{a.Name, a.Type}], a)
	}
	return x
}

// about lists the leases of a planned address and those of its device.
func (x index) about(a Assignment) []Lease {
	out := slices.Clone(x.leasedAt[a.Address])
	for _, l := range x.leased[a.Device] {
		if l.Address != a.Address {
			out = append(out, l)
		}
	}
	return out
}

// alias returns the target of a CNAME at this name. No address can stand beside
// one.
func (x index) alias(name string) string {
	for _, r := range x.names[name] {
		if r.Type == "CNAME" {
			return strings.Join(r.Values, ", ")
		}
	}
	return ""
}

// A reservation can outlive the lease. Check the zone data independently of
// the lookups made for active clients. Only use a complete snapshot.
func (s Snapshot) reservedPTR(x index, planned, reserved Assignment) string {
	if reserved.Device == "" || reserved.Device != planned.Device || reserved.Device == OtherIdentifier || reserved.Address == planned.Address {
		return ""
	}
	name, err := dns.ReverseAddr(reserved.Address)
	if err != nil || !dns.IsSubDomain(s.Scope.Reverse, name) {
		return ""
	}
	for _, rr := range x.names[name] {
		if rr.Zone != s.Scope.Reverse {
			continue
		}
		if rr.Type == "CNAME" || rr.Type == "PTR" && rr.Policy != "" {
			return "Check the alias or provider policy for the reverse name of the reserved address " + reserved.Address + "."
		}
		if rr.Type == "PTR" && len(rr.Values) > 0 {
			if len(rr.Values) == 1 && rr.Values[0] == planned.Name {
				return ""
			}
			return "The PTR for the reserved address " + reserved.Address + " points to " + strings.Join(rr.Values, ", ") + " in the observed zone."
		}
	}
	return "No PTR for the reserved address " + reserved.Address + " was observed in " + s.Scope.Reverse
}

// Disagreements names each planned device that the services treat differently.
func (s Snapshot) Disagreements(now time.Time) (out []string) {
	if !s.Complete(now) {
		return nil
	}
	x := s.index()
	repairs := s.repairs(x, now)
	for _, r := range repairs {
		if r.Keep != "plan" {
			continue
		}
		var parts []string
		for _, x := range r.Steps {
			parts = append(parts, fmt.Sprintf("%s has %s for %s and the plan needs %s", x.Provider, x.Before, x.Target, x.After))
		}
		text := "The plan and the services disagree about " + r.Name + " at " + r.Address + "."
		if len(parts) > 0 {
			text += " " + strings.Join(parts, ". ") + "."
		}
		for _, reserved := range x.kept[r.Device] {
			planned := Assignment{Address: r.Address, Device: r.Device, Name: r.Name}
			if warning := s.reservedPTR(x, planned, reserved); warning != "" {
				text += " " + warning
			}
		}
		out = append(out, text)
	}
	if len(repairs) >= maxRepairs {
		out = append(out, "More devices disagree with the plan than this list can hold.")
	}
	return
}

// usedBy lists the addresses that Kea ties to this device now.
func (x index) usedBy(a Assignment, now time.Time) []string {
	var out []string
	for _, r := range x.kept[a.Device] {
		out = append(out, r.Address)
	}
	for _, l := range x.leased[a.Device] {
		if l.State == 0 && l.End > now.Unix() {
			out = append(out, l.Address)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s Snapshot) repair(x index, a Assignment, address string, used []string) Repair {
	r := Repair{Name: a.Name, Device: a.Device, Address: address}
	block := func(why string) {
		if r.Blocked == "" {
			r.Blocked = why
		}
	}
	step := func(provider, target, before, after string) {
		back := "Restore " + before + "."
		if before == "absent" {
			back = "Remove it again."
		}
		r.Steps = append(r.Steps, Step{provider, target, before, after, back})
	}
	if address != a.Address {
		step("Address plan", a.Name, a.Address, address)
	}
	for _, p := range x.planned[address] {
		if p != a {
			block(address + " is planned for " + p.Name)
		}
	}
	short := strings.TrimSuffix(a.Name, ".")
	for _, r := range x.kept[a.Device] {
		if r.Address != address {
			step(s.DHCPSource(), a.Device, r.Address+" "+r.Name, address+" "+short)
		}
	}
	for _, r := range x.reservedAt[address] {
		if r.Device != a.Device {
			block(address + " is reserved for " + r.Device)
		}
	}
	for _, l := range x.leasedAt[address] {
		if l.Device != a.Device && l.State == 0 {
			block(address + " has a lease of " + l.Device)
		}
		if l.State == 1 {
			block("a client declined " + address)
		}
	}
	reverse, _ := dns.ReverseAddr(address)
	if to := x.alias(a.Name); to != "" {
		block(a.Name + " is an alias (CNAME) of " + to + ". An address cannot stand beside it. Remove the alias or choose another name with its owner")
	}
	if address != a.Address {
		// Nobody planned this address for the device, so whatever else uses it
		// comes first.
		if len(x.kept[a.Device]) == 0 {
			step(s.DHCPSource(), a.Device, "absent", address+" "+short)
		}
		for _, name := range x.points[address] {
			if name != a.Name {
				block(name + " also has the address " + address)
			}
		}
		for _, r := range x.names[reverse] {
			if len(r.Values) != 1 || r.Values[0] != a.Name {
				block("the reverse name of " + address + " belongs to " + strings.Join(r.Values, ", "))
			}
		}
	}
	want := map[[2]string]string{{a.Name, AddressType(address)}: address, {reverse, "PTR"}: a.Name}
	// A name left behind at the other address would still point to this device.
	for _, old := range append([]string{a.Address}, used...) {
		if rev, _ := dns.ReverseAddr(old); old != address {
			want[[2]string{rev, "PTR"}] = ""
		}
	}
	for _, key := range sortedKeys(want) {
		value, before, ttl := want[key], "absent", Plan{RecordTTL: s.RecordTTL}.TTL()
		same := value == ""
		for _, set := range x.names[key[0]] {
			if set.Type != key[1] {
				continue
			}
			ours := len(set.Values) == 1 && set.Values[0] == a.Name
			if value == "" && !ours {
				break // Somebody else's name. Leave it alone.
			}
			before, ttl = strings.Join(set.Values, ", "), set.TTL
			same = value != "" && len(set.Values) == 1 && set.Values[0] == value
			if !same && (set.Policy != "" || len(set.Disabled) > 0 || set.HasComments) {
				block(key[0] + " " + key[1] + " has settings that only its provider can change")
			} else if !same && len(set.Values) > 1 {
				block(key[0] + " " + key[1] + " has several values. Decide on each with its owner")
			}
		}
		if same {
			continue
		}
		after := "absent"
		if value != "" {
			after = fmt.Sprintf("%s TTL %d", value, ttl)
		}
		step(s.ZoneSource(), key[0]+" "+key[1], before, after)
	}
	return r
}

func sortedKeys(m map[[2]string]string) [][2]string {
	var out [][2]string
	for k := range m {
		out = append(out, k)
	}
	slices.SortFunc(out, func(a, b [2]string) int { return strings.Compare(a[1]+a[0], b[1]+b[0]) })
	return out
}
