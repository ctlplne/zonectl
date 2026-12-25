// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DeviceCheck compares one change with the live provider state.
type DeviceCheck struct {
	ID, State, Revision, Name, Address, Device string
	Checked                                    time.Time
	// Complete is false if a source is missing. Drift is then not conclusive.
	Complete bool
	Expected bool // the change should be published in this state
	Drift    []string
	// Elsewhere is what independent observers reported. It is not part of the
	// result, and an empty list is normal.
	Elsewhere []Elsewhere
}

// Check reports every difference between a published change and what the
// providers hold now. It never judges a change that is still in progress.
func (p Plan) Check(state string, s Snapshot, now time.Time) DeviceCheck {
	a := p.Claim
	out := DeviceCheck{ID: p.ID, State: state, Revision: Fingerprint(p), Name: a.Name, Address: a.Address, Device: a.Device, Checked: now.UTC(), Drift: []string{}, Elsewhere: []Elsewhere{}}
	out.Complete = s.Scope == p.Scope && s.Complete(now) && s.HasDNSPaths(a, now)
	out.Expected = slices.Contains([]string{"awaiting-observation", "verified", "retire-proposed", "retire-approved"}, state)
	if out.Expected && out.Complete {
		out.Drift = p.differences(s)
	}
	return out
}

// differences lists what the providers hold instead of the published change.
func (p Plan) differences(s Snapshot) []string {
	a, out := p.Claim, []string{}
	add := func(s string) { out = append(out, s) }
	reserved := false
	for _, r := range s.Network.Reservations {
		if r.Address != a.Address && r.Device != a.Device {
			continue
		}
		if r.Address == a.Address && r.Device == a.Device && strings.TrimSuffix(r.Name, ".") == strings.TrimSuffix(a.Name, ".") {
			reserved = true
			continue
		}
		add("Kea reserves " + r.Address + " for " + r.Device + " (" + r.Name + ")")
	}
	if !reserved {
		add("the Kea reservation is missing or different")
	}
	rev, _ := dns.ReverseAddr(a.Address)
	for _, x := range []struct{ name, typ, value string }{{a.Name, AddressType(a.Address), a.Address}, {rev, "PTR", a.Name}} {
		found := false
		for _, r := range s.Records {
			if r.Name != x.name || r.Beside(x.typ) {
				continue
			}
			if r.Type != x.typ {
				add(x.name + " also has a " + r.Type + " record")
				continue
			}
			found = true
			if r.Policy != "" || len(r.Values) != 1 || r.Values[0] != x.value || len(r.Disabled) > 0 {
				add(x.typ + " is " + strings.Join(r.Values, ", ") + ", expected " + x.value)
			} else if r.TTL != p.TTL() {
				add("the TTL of the " + x.typ + " record changed")
			}
		}
		if !found {
			add("the " + x.typ + " record is missing")
		}
		for _, ans := range s.Answers {
			if ans.Name == x.name && ans.Type == x.typ && (len(ans.Values) != 1 || ans.Values[0] != x.value) {
				got := strings.Join(ans.Values, ", ")
				if got == "" {
					got = ans.Status
				}
				add("the " + ans.Source.System + " answers " + got + " for " + x.typ)
			}
		}
	}
	return out
}
