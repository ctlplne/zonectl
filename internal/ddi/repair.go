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
	out := []Repair{}
	if !s.Complete(now) {
		return out
	}
	for _, a := range s.Plan {
		if len(out) >= maxRepairs {
			break
		}
		used := s.usedBy(a, now)
		plan := s.repair(a, a.Address, used)
		if len(plan.Steps) == 0 && plan.Blocked == "" {
			continue
		}
		plan.Keep = "plan"
		out = append(out, plan)
		if len(used) == 1 && used[0] != a.Address {
			device := s.repair(a, used[0], used)
			device.Keep = "device"
			out = append(out, device)
		}
	}
	return out
}

// Disagreements names every planned device that the live services treat
// differently, in one sentence each.
func (s Snapshot) Disagreements(now time.Time) (out []string) {
	repairs := s.Repairs(now)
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
		out = append(out, text)
	}
	if len(repairs) >= maxRepairs {
		out = append(out, "More devices disagree with the plan than this list can hold.")
	}
	return
}

// usedBy lists the addresses that Kea ties to this device now.
func (s Snapshot) usedBy(a Assignment, now time.Time) []string {
	var out []string
	for _, r := range s.Network.Reservations {
		if r.Device == a.Device {
			out = append(out, r.Address)
		}
	}
	for _, l := range s.Network.Leases {
		if l.Device == a.Device && l.State == 0 && l.End > now.Unix() {
			out = append(out, l.Address)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s Snapshot) repair(a Assignment, address string, used []string) Repair {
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
	for _, p := range s.Plan {
		if p != a && p.Address == address {
			block(address + " is planned for " + p.Name)
		}
	}
	short := strings.TrimSuffix(a.Name, ".")
	for _, x := range s.Network.Reservations {
		switch {
		case x.Device == a.Device && x.Address != address:
			step(s.DHCPSource(), a.Device, x.Address+" "+x.Name, address+" "+short)
		case x.Device != a.Device && x.Address == address:
			block(address + " is reserved for " + x.Device)
		}
	}
	for _, l := range s.Network.Leases {
		if l.Address == address && l.Device != a.Device && l.State == 0 {
			block(address + " has a lease of " + l.Device)
		}
		if l.Address == address && l.State == 1 {
			block("a client declined " + address)
		}
	}
	reverse, _ := dns.ReverseAddr(address)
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
		for _, x := range s.Records {
			if x.Name != key[0] || x.Type != key[1] {
				continue
			}
			ours := len(x.Values) == 1 && x.Values[0] == a.Name
			if value == "" && !ours {
				break // Somebody else's name. Leave it alone.
			}
			before, ttl = strings.Join(x.Values, ", "), x.TTL
			same = value != "" && len(x.Values) == 1 && x.Values[0] == value
			if !same && (x.Policy != "" || len(x.Disabled) > 0 || x.HasComments) {
				block(key[0] + " " + key[1] + " has settings that only its provider can change")
			} else if !same && len(x.Values) > 1 {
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
