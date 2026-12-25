// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Occupied is space an external address plan uses but that cannot become one
// device assignment. It is never available, whatever the reason.
type Occupied struct {
	First, Last, Object  string
	Name, Device, Reason string
	// Kept holds the values of the fields that the site profile asks to keep.
	Kept map[string]string `json:",omitempty"`
}

// IPAMRow keeps the external identifiers beside the assignment they produced.
type IPAMRow struct {
	Assignment
	ID              int64
	Ref             string `json:",omitempty"`
	Node, Interface string
	Unmapped        []string
	// Kept is keyed by the import column of the field, such as description.
	Kept map[string]string `json:",omitempty"`
}

// IPAM is one complete read of an external address plan. Revision covers its
// content and excludes the observation time.
type IPAM struct {
	Source           Source
	Version, Routing string
	// Network identifies the network record of products without numeric IDs.
	Network  string `json:",omitempty"`
	PrefixID int64
	Revision string
	Rows     []IPAMRow
	Occupied []Occupied
	Notes    []string
}

// Record names the external object behind a row.
func (r IPAMRow) Record() string {
	if r.Ref != "" {
		return r.Ref
	}
	return "ip-address/" + strconv.FormatInt(r.ID, 10)
}

// Seal records the content revision after a complete read.
func (i *IPAM) Seal() {
	content := []any{i.PrefixID, i.Routing, i.Rows, i.Occupied, i.Notes}
	if i.Network != "" {
		content = append(content, i.Network)
	}
	i.Revision = Fingerprint(content)
}

// Plan returns only the rows that name a single device.
func (i IPAM) Plan() []Assignment {
	out := make([]Assignment, 0, len(i.Rows))
	for _, r := range i.Rows {
		out = append(out, r.Assignment)
	}
	return out
}

func (o Occupied) bounds() (netip.Addr, netip.Addr, bool) {
	lo, e := netip.ParseAddr(o.First)
	hi, e2 := netip.ParseAddr(o.Last)
	return lo, hi, e == nil && e2 == nil && !hi.Less(lo)
}

// blocks reports whether the external plan prevents this allocation. Names and
// devices count even when the record could not be imported.
func (i *IPAM) blocks(ip netip.Addr) (bool, error) {
	if i == nil {
		return false, nil
	}
	for _, o := range i.Occupied {
		lo, hi, ok := o.bounds()
		if !ok {
			return true, errors.New("unreadable occupied range")
		}
		if ip.Compare(lo) >= 0 && ip.Compare(hi) <= 0 {
			return true, nil
		}
	}
	return false, nil
}
func (i *IPAM) identifies(name, device string) bool {
	if i == nil {
		return false
	}
	for _, o := range i.Occupied {
		if o.Device != "" && o.Device == device || o.Name != "" && strings.EqualFold(strings.TrimSuffix(o.Name, "."), strings.TrimSuffix(name, ".")) {
			return true
		}
	}
	return false
}

// IPAMChange compares a new external read with the saved plan and claims.
type IPAMChange struct{ Address, Kind, Saved, Current string }

func describe(a Assignment) string {
	return strings.TrimSpace(strings.Join([]string{a.Name, a.Device, a.Owner, a.Tags}, " "))
}

// Changes lists differences in both directions. Claims held by zonectl are
// reported when the external plan does not list the same device.
func (i IPAM) Changes(saved, claims []Assignment) []IPAMChange {
	out := []IPAMChange{}
	current := map[string]Assignment{}
	before := map[string]Assignment{}
	for _, a := range saved {
		before[a.Address] = a
	}
	for _, a := range i.Plan() {
		current[a.Address] = a
		old, ok := before[a.Address]
		switch {
		case !ok:
			out = append(out, IPAMChange{a.Address, "added", "", describe(a)})
		case old != a:
			out = append(out, IPAMChange{a.Address, "changed", describe(old), describe(a)})
		}
	}
	for _, a := range saved {
		if _, ok := current[a.Address]; !ok {
			out = append(out, IPAMChange{a.Address, "removed", describe(a), ""})
		}
	}
	for _, a := range claims {
		now, ok := current[a.Address]
		if !ok {
			out = append(out, IPAMChange{a.Address, "claim missing", describe(a), ""})
		} else if now.Device != a.Device || now.Name != a.Name {
			out = append(out, IPAMChange{a.Address, "claim conflict", describe(a), describe(now)})
		}
	}
	return out
}

func (i *IPAM) findings(now time.Time, add func(Assignment, string, string, string)) {
	if i == nil {
		return
	}
	if !i.Source.Fresh(now) {
		add(Assignment{}, i.Source.System, "Unavailable or expired. "+i.Source.Problem, "Read the address plan again before requesting a device.")
	}
	for _, o := range i.Occupied {
		where := o.First
		if o.Last != o.First {
			where += " - " + o.Last
		}
		add(Assignment{Address: where, Name: o.Name, Device: o.Device}, i.Source.System, o.Object+" is held. "+o.Reason, "Complete or remove the record at its source. It stays unavailable here until then.")
	}
}
