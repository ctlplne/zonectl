// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// MaxMoveSets limits one move, so that its plan can be read and approved.
const MaxMoveSets = 5000

// MoveRow is one record set seen at the current provider or at the new one.
type MoveRow struct {
	Zone, Name, Type string
	State            string // same, missing, different, extra, target or review
	TTL              uint32
	Values           []string
	Target           []string `json:",omitempty"`
	TargetTTL        uint32   `json:",omitempty"`
	Note             string   `json:",omitempty"`
}

// MoveSet is one record set to create at the new provider.
type MoveSet struct {
	Zone, Name, Type string
	TTL              uint32
	Values           []string
}

func (s MoveSet) Record() Record {
	return Record{Zone: s.Zone, Name: s.Name, Type: s.Type, TTL: s.TTL, Values: s.Values}
}

// Key names a record set.
func (s MoveSet) Key() string { return s.Zone + " " + s.Name + " " + s.Type }

// ZoneMove is the state of one move, rebuilt from its events.
type ZoneMove struct {
	Revision, From, To, Reason string
	State                      string // proposed, approved, staged or withdrawn
	Requester, Approver        string
	Proposed                   time.Time
	Steps                      []MoveSet
	// Sent holds the sets that this move was allowed to create.
	Sent []string
	// Stays names the sets that its withdrawal left at the new provider, because
	// somebody had changed them there.
	Stays []string `json:",omitempty"`
}

// ownedByTarget are types that a provider makes itself.
var ownedByTarget = []string{"SOA", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY"}

// caseless are types whose values are host names or start with numbers and a
// host name, so letter case has no meaning.
var caseless = []string{"NS", "CNAME", "PTR", "MX", "SRV", "DNAME"}

// MoveValues makes the values of two providers comparable.
func MoveValues(typ string, values []string) []string {
	out := append([]string{}, values...) // Never null in the API.
	for i, v := range out {
		v = strings.Join(strings.Fields(v), " ")
		if typ == "TXT" || typ == "SPF" || typ == "CAA" {
			v = strings.TrimSpace(values[i]) // Spaces inside quotes count.
		}
		if slices.Contains(caseless, typ) {
			v = strings.ToLower(v)
		}
		out[i] = v
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CompareZones lists every record set of both providers. can tells whether the
// new provider's adapter writes a type.
func CompareZones(from, to []Record, can func(typ string) bool) []MoveRow {
	type pair struct{ from, to *Record }
	sets := map[string]*pair{}
	order := []string{}
	at := func(r *Record) *pair {
		k := r.Zone + " " + r.Name + " " + r.Type
		if sets[k] == nil {
			sets[k] = &pair{}
			order = append(order, k)
		}
		return sets[k]
	}
	review := map[string]string{}
	names := map[string][]string{} // types at each target name
	for i := range from {
		p := at(&from[i])
		if p.from != nil { // several routing variants of one set
			review[from[i].Zone+" "+from[i].Name+" "+from[i].Type] = "The current provider answers this name by its own rules: " + cmp.Or(from[i].Policy, p.from.Policy) + ". Rebuild that at the new provider."
		}
		p.from = &from[i]
	}
	for i := range to {
		at(&to[i]).to = &to[i]
		names[to[i].Name] = append(names[to[i].Name], to[i].Type)
	}
	rows := []MoveRow{}
	for _, k := range order {
		p := sets[k]
		some := p.from
		if some == nil {
			some = p.to
		}
		row := MoveRow{Zone: some.Zone, Name: some.Name, Type: some.Type, Values: []string{}}
		if p.from != nil {
			row.TTL, row.Values = p.from.TTL, MoveValues(row.Type, p.from.Values)
		}
		if p.to != nil {
			row.TargetTTL, row.Target = p.to.TTL, MoveValues(row.Type, p.to.Values)
		}
		apex := row.Name == row.Zone
		switch {
		case slices.Contains(ownedByTarget, row.Type) || apex && row.Type == "NS":
			row.State, row.Note = "target", "The new provider sets this itself. Compare it before the change of delegation."
		case p.from == nil:
			row.State, row.Note = "extra", "Only at the new provider. It stays as it is."
		case review[k] != "":
			row.State, row.Note = "review", review[k]
		case p.from.Policy != "":
			row.State, row.Note = "review", "The current provider answers this name by its own rules: "+p.from.Policy+". Rebuild that at the new provider."
		case len(p.from.Values) == 0:
			row.State, row.Note = "review", "Every value is disabled at the current provider, so nothing is copied."
		case p.to != nil && p.to.Policy != "":
			row.State, row.Note = "review", "The new provider already answers this name by its own rules: "+p.to.Policy+"."
		case p.to != nil && slices.Equal(row.Values, row.Target) && row.TTL == row.TargetTTL:
			row.State = "same"
		case p.to != nil:
			row.State, row.Note = "different", "zonectl never overwrites this. Decide which side is right and correct the other."
		case row.Type != "CNAME" && slices.Contains(names[row.Name], "CNAME") || row.Type == "CNAME" && len(names[row.Name]) > 0:
			row.State, row.Note = "different", "The new provider has another record at this name, which cannot stand beside an alias."
		case !can(row.Type):
			row.State, row.Note = "review", "zonectl cannot write this type at the new provider. Add it by hand."
		default:
			row.State = "missing"
			switch {
			case len(p.from.Disabled) > 0:
				row.Note = "Disabled values stay behind."
			case p.from.HasComments:
				row.Note = "Comments and tags stay behind."
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b MoveRow) int {
		return cmp.Or(cmp.Compare(a.Zone, b.Zone), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type))
	})
	return rows
}

// MoveSteps lists what a move would create.
func MoveSteps(rows []MoveRow) []MoveSet {
	out := []MoveSet{}
	for _, r := range rows {
		if r.State == "missing" {
			out = append(out, MoveSet{r.Zone, r.Name, r.Type, r.TTL, r.Values})
		}
	}
	// Addresses go first. Some servers refuse a record that points to a name
	// without one.
	late := func(typ string) int {
		if typ == "A" || typ == "AAAA" {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(out, func(a, b MoveSet) int { return cmp.Compare(late(a.Type), late(b.Type)) })
	return out
}

// MoveRevision covers everything an approver decides on. A change at either
// provider gives another revision, except for values the providers own.
func MoveRevision(scope Scope, from, to string, rows []MoveRow) string {
	kept := []MoveRow{}
	for _, r := range rows {
		if r.State != "target" {
			kept = append(kept, r)
		}
	}
	return Fingerprint([]any{scope, from, to, kept})
}

// Remaining checks an approved move against the zones as they are now. It
// returns the sets that still have to be created. Any other difference from
// the approved plan stops the move.
func (m ZoneMove) Remaining(rows []MoveRow) ([]MoveSet, error) {
	now := map[string]MoveRow{}
	for _, r := range rows {
		now[MoveSet{Zone: r.Zone, Name: r.Name, Type: r.Type}.Key()] = r
	}
	out := []MoveSet{}
	planned := map[string]bool{}
	for _, s := range m.Steps {
		planned[s.Key()] = true
		r, ok := now[s.Key()]
		if !ok || r.TTL != s.TTL || !slices.Equal(r.Values, s.Values) {
			return nil, errors.New("the current provider changed " + s.Name + " " + s.Type + " after the approval. Propose the move again")
		}
		switch r.State {
		case "same":
		case "missing":
			out = append(out, s)
		default:
			return nil, errors.New("the new provider has another " + s.Name + " " + s.Type + ". " + r.Note)
		}
	}
	for _, r := range rows {
		if r.State == "missing" && !planned[MoveSet{Zone: r.Zone, Name: r.Name, Type: r.Type}.Key()] {
			return nil, errors.New("the current provider gained " + r.Name + " " + r.Type + " after the approval. Propose the move again")
		}
	}
	return out, nil
}

// Beyond names the zones in which this move created something, and which nobody
// compares any more.
func (m ZoneMove) Beyond(zones []string) (lost []string) {
	for _, s := range m.Steps {
		if slices.Contains(m.Sent, s.Key()) && !slices.Contains(zones, s.Zone) && !slices.Contains(lost, s.Zone) {
			lost = append(lost, s.Zone)
		}
	}
	return lost
}

// Undo lists the sets this move created that are still exactly as it left them.
// kept names those that changed since and therefore stay.
func (m ZoneMove) Undo(rows []MoveRow) (remove []MoveSet, kept []string) {
	at := map[string]MoveRow{}
	for _, r := range rows {
		at[MoveSet{Zone: r.Zone, Name: r.Name, Type: r.Type}.Key()] = r
	}
	for _, s := range m.Steps {
		r, ok := at[s.Key()]
		if !slices.Contains(m.Sent, s.Key()) || !ok || r.Target == nil {
			continue
		}
		if r.TargetTTL == s.TTL && slices.Equal(r.Target, s.Values) {
			remove = append(remove, s)
		} else {
			kept = append(kept, s.Name+" "+s.Type)
		}
	}
	return remove, kept
}

// Left names those sets of a withdrawn move that the new provider still has.
func (m ZoneMove) Left(rows []MoveRow) (out []string) {
	for _, r := range rows {
		if name := r.Name + " " + r.Type; r.Target != nil && slices.Contains(m.Stays, name) {
			out = append(out, name)
		}
	}
	return out
}

// Together joins the current move with the earlier ones between the same two
// providers since the last withdrawal.
func Together(list []ZoneMove) ZoneMove {
	out := list[len(list)-1]
	out.Steps, out.Sent = nil, nil
	seen := map[string]bool{}
	for i := len(list) - 1; i >= 0; i-- {
		m := list[i]
		if m.State == "withdrawn" && i < len(list)-1 || m.From != out.From || m.To != out.To {
			break
		}
		for _, s := range m.Steps {
			if !seen[s.Key()] {
				seen[s.Key()] = true
				out.Steps = append(out.Steps, s)
			}
		}
		out.Sent = append(out.Sent, m.Sent...)
	}
	return out
}

// Moves rebuilds every move of a site, oldest first.
func Moves(events []WindowEvent) ([]ZoneMove, error) {
	out := []ZoneMove{}
	for _, e := range events {
		var b struct {
			ZoneMove
			Keys []string
		}
		if json.Unmarshal(e.Body, &b) != nil || b.Revision == "" {
			return nil, errors.New("unreadable move")
		}
		if e.Kind == "move-proposed" {
			m := b.ZoneMove
			m.State, m.Requester, m.Proposed = "proposed", e.Actor, e.Occurred.UTC()
			out = append(out, m)
			continue
		}
		if len(out) == 0 || out[len(out)-1].Revision != b.Revision {
			return nil, errors.New("a move event without its move")
		}
		m := &out[len(out)-1]
		switch e.Kind {
		case "move-approved":
			m.State, m.Approver = "approved", e.Actor
		case "move-step":
			for _, k := range b.Keys {
				if !slices.Contains(m.Sent, k) {
					m.Sent = append(m.Sent, k)
				}
			}
		case "move-staged":
			m.State = "staged"
		case "move-withdrawn":
			m.State, m.Stays = "withdrawn", b.Stays
		}
	}
	return out, nil
}
