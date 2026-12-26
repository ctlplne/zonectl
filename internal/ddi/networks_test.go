// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func steps(t *testing.T, sheet string) []NetStep {
	t.Helper()
	list, err := ReadNetSheet(sheet)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// planned applies sheets to an empty plan and fails on any problem.
func planned(t *testing.T, sheets ...string) Networks {
	t.Helper()
	n := Networks{}
	for _, s := range sheets {
		e, err := n.Change(steps(t, s), nil)
		if err != nil {
			t.Fatal(err)
		}
		n = e.After()
	}
	return n
}

func list(n Networks) string {
	var out []string
	for _, b := range n.Blocks() {
		out = append(out, strings.TrimSpace(b.Domain+" "+b.Prefix+" "+b.Kind+" "+b.Name))
	}
	return strings.Join(out, "\n")
}

const office = `domain,prefix,kind,name,owner,vlan,group,team,reviewers,field.room,fields,note
corp,,domain,Company network,Network team,,,,,,rd=65000:1,
corp,10.0.0.0/8,container,All sites,,,,,,,,
corp,10.20.0.0/16,container,Berlin,Berlin IT,,,anna | group:net-berlin,ben,,,Handed over in 2026
corp,10.20.0.0/24,network,Printers,Berlin IT,20,berlin,,,B2,cost=4711,
corp,10.20.1.0/24,network,Desks,Berlin IT,21,berlin,,,,,
corp,10.20.4.0/22,reserved,For the new hall,,,,,,,,
corp,2001:db8::/32,container,,,,,,,,,
corp,2001:db8:20::/64,network,Printers IPv6,Berlin IT,20,berlin,,,,,
lab,,domain,Test benches,,,,,,,,
lab,10.20.0.0/24,network,Bench,,,,,,,,
`

func TestNetworkPlan(t *testing.T) {
	n := planned(t, office)
	if len(n.Blocks()) != 10 {
		t.Fatal(list(n))
	}
	b, ok := n.get("corp", netip.MustParsePrefix("10.20.0.0/24"))
	if !ok || b.VLAN != 20 || b.Fields["room"] != "B2" || b.Fields["cost"] != "4711" {
		t.Error(b)
	}
	// The same prefix in another routing domain is another network.
	if got := n.above("corp", netip.MustParsePrefix("10.20.0.0/24")); len(got) != 3 || got[0].Prefix != "10.20.0.0/16" || got[2].Kind != RoutingDomain {
		t.Error(got)
	}
	view := n.View(func(b Block) bool { return true })
	if view[3].Depth != 3 || view[2].Percent != 2 || view[2].Largest != "10.20.128.0/17" || view[2].Size != "65536" || view[2].Free != "64000" {
		t.Errorf("%+v", view[2:4])
	}
	// A person sees what was handed to them, and nothing beside it.
	mine := n.View(func(b Block) bool { return slices.Contains(b.Team, "anna") })
	if len(mine) != 4 || mine[0].Prefix != "10.20.0.0/16" || mine[0].Depth != 0 || mine[3].Prefix != "10.20.4.0/22" {
		t.Errorf("%+v", mine)
	}
	for query, want := range map[string]int{"10.20.0.7": 4, "10.20.4.0/23": 3, "vlan 20": 2, "VLAN021": 1, "berlin it": 4, "cost=4711": 1, "group:net-berlin": 1, "2001:db8:20::1": 2, "nothing": 0} {
		got := 0
		for _, b := range n.Blocks() {
			if NetMatch(query)(b) {
				got++
			}
		}
		if got != want {
			t.Errorf("%q finds %d entries, want %d", query, got, want)
		}
	}
	// Writing the plan as a sheet and reading it again gives the same plan.
	var text strings.Builder
	w := csv.NewWriter(&text)
	w.WriteAll(NetSheet(n.Blocks()))
	again := planned(t, text.String())
	if Fingerprint(again.Blocks()) != Fingerprint(n.Blocks()) {
		t.Error(text.String())
	}
	if _, err := n.Change(steps(t, text.String()), nil); err == nil || err.Error() != "this sheet changes nothing" {
		t.Error(err)
	}
}

func TestNetworkSteps(t *testing.T) {
	for name, tc := range map[string]struct{ sheet, want, said string }{
		"next takes the smallest gap that fits": {"action,domain,prefix,length,name\nnext,corp,10.20.0.0/16,25,Cameras", "corp 10.20.2.0/25 network Cameras", "which is 10.20.2.0/25"},
		"next large":                            {"action,domain,prefix,length,name\nnext,corp,10.20.0.0/16,18,Hall", "corp 10.20.64.0/18 network Hall", ""},
		"two in one sheet":                      {"action,domain,prefix,length,name\nnext,corp,10.20.0.0/16,24,A\nnext,corp,10.20.0.0/16,24,B", "corp 10.20.3.0/24 network B", ""},
		"next of a container":                   {"action,domain,prefix,length,kind,name\nnext,corp,10.0.0.0/8,16,container,Hamburg", "corp 10.21.0.0/16 container Hamburg", ""},
		"next IPv6":                             {"action,domain,prefix,length,name\nnext,corp,2001:db8::/32,64,Desks", "corp 2001:db8:20:1::/64 network Desks", ""},
		"split a network":                       {"action,domain,prefix,length\nsplit,corp,10.20.0.0/24,26", "corp 10.20.0.192/26 network Printers 4", "into 4 parts of /26"},
		"split around the inside":               {"action,domain,prefix,length\nsplit,corp,10.20.0.0/16,17", "corp 10.20.0.0/17 container Berlin 1\ncorp 10.20.0.0/24 network Printers", ""},
		"split keeps an equal entry":            {"action,domain,prefix,length\nsplit,corp,10.20.0.0/16,22", "corp 10.20.4.0/22 reserved For the new hall\ncorp 10.20.8.0/22 container Berlin 3", ""},
		"merge":                                 {"action,domain,prefix,vlan,name\nmerge,corp,10.20.0.0/23,20,Office", "corp 10.20.0.0/23 network Office", "takes the name, owner, note and fields of 10.20.0.0/24"},
		"edit":                                  {"action,domain,prefix,note,field.room\nedit,corp,10.20.0.0/24,Second floor,-", "corp 10.20.0.0/24 network Printers", "Edit"},
		"a container around existing ones":      {"domain,prefix,name\ncorp,10.20.0.0/22,Floor", "corp 10.20.0.0/22 container Floor\ncorp 10.20.0.0/24", "Add"},
		"semicolons and a byte order mark":      {"\ufeffAction;Domain;Prefix;Name\r\nadd;corp;10.30.0.0/24;'=Sum\r\n;;;\r\n", "corp 10.30.0.0/24 network =Sum", ""},
		"a new routing domain":                  {"domain,prefix,name\nguest,,Guests\nguest,10.20.0.0/24,WLAN", "guest  domain Guests\nguest 10.20.0.0/24 network WLAN", ""},
		"remove bottom up":                      {"action,domain,prefix\nremove,lab,10.20.0.0/24\nremove,lab,", "corp  domain", "Remove routing domain lab"},
	} {
		e, err := planned(t, office).Change(steps(t, tc.sheet), nil)
		if err != nil {
			t.Error(name, err)
			continue
		}
		if got := list(e.After()); !strings.Contains(got, strings.ReplaceAll(tc.want, "  domain", " domain")) && !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s\n%s", name, tc.want, got)
		}
		if !strings.Contains(strings.Join(e.Summary, "\n"), tc.said) {
			t.Errorf("%s: %s", name, e.Summary)
		}
	}
	for name, tc := range map[string]struct{ sheet, want string }{
		"inside a network":      {"domain,prefix\ncorp,10.20.0.0/25", "lies inside the network 10.20.0.0/24"},
		"inside reserved":       {"domain,prefix\ncorp,10.20.5.0/24", "is reserved"},
		"unknown domain":        {"domain,prefix\nCorp,10.20.5.0/24", "routing domain Corp is not in the plan yet"},
		"host bits":             {"domain,prefix\ncorp,10.30.0.1/24", "all host bits clear"},
		"add twice":             {"action,domain,prefix\nadd,corp,10.20.0.0/24", "already in the plan"},
		"edit unknown":          {"action,domain,prefix,name\nedit,corp,10.99.0.0/24,X", "is not in the plan"},
		"full container":        {"action,domain,prefix,length\nnext,corp,10.20.0.0/16,17\nnext,corp,10.20.0.0/16,17", "line 3: 10.20.0.0/16 in corp has no free /17"},
		"next in a network":     {"action,domain,prefix,length\nnext,corp,10.20.0.0/24,26", "is not a container"},
		"next too short":        {"action,domain,prefix,length\nnext,corp,10.20.0.0/16,16", "greater than 16"},
		"split too far":         {"action,domain,prefix,length\nsplit,corp,10.0.0.0/8,24", "2 to 256 parts"},
		"split below the parts": {"action,domain,prefix,length\nsplit,corp,10.20.0.0/16,23", "10.20.4.0/22 inside it is larger than a /23"},
		"merge with a hole":     {"action,domain,prefix\nmerge,corp,10.20.0.0/22", "10.20.2.0/23 is not in the plan"},
		"merge other VLANs":     {"action,domain,prefix\nmerge,corp,10.20.0.0/23", "different VLANs"},
		"merge nothing":         {"action,domain,prefix\nmerge,corp,10.40.0.0/23", "no two entries"},
		"merge onto an entry":   {"action,domain,prefix\nmerge,corp,10.20.0.0/16", "must not be in the plan yet"},
		"remove a full one":     {"action,domain,prefix\nremove,corp,10.20.0.0/16", "still holds 3 other entries"},
		"VLAN in two domains":   {"domain,prefix,vlan,group\nlab,10.21.0.0/24,20,berlin", "VLAN 20 of berlin would carry networks of two routing domains"},
		"VLAN on a container":   {"action,domain,prefix,vlan\nedit,corp,10.0.0.0/8,4", "belongs to a network"},
		"VLAN 4095":             {"action,domain,prefix,vlan\nedit,corp,10.20.0.0/24,4095", "1 to 4094"},
		"team on a network":     {"action,domain,prefix,team\nedit,corp,10.20.0.0/24,anna", "handed to a team"},
		"nothing":               {"action,domain,prefix,name\nedit,corp,10.20.0.0/24,Printers", "changes nothing"},
		"two kinds":             {"action,domain,prefix,kind\nedit,corp,10.20.0.0/24,subnet", "domain, container, network or reserved"},
	} {
		if _, err := planned(t, office).Change(steps(t, tc.sheet), nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct{ sheet, want string }{
		"empty":           {"", "column names"},
		"no lines":        {"domain,prefix\n,\n", "no lines"},
		"unknown column":  {"domain,prefix,site\ncorp,,x", `unknown column "site"`},
		"column twice":    {"domain,prefix,Domain\ncorp,,x", "there twice"},
		"missing column":  {"domain,name\ncorp,x", "columns domain and prefix"},
		"unknown action":  {"action,domain,prefix\nmove,corp,", "the action is one of"},
		"length":          {"action,domain,prefix,length\nadd,corp,10.0.0.0/8,9", "need a length"},
		"no length":       {"action,domain,prefix\nsplit,corp,10.0.0.0/8", "need a length"},
		"length text":     {"action,domain,prefix,length\nnext,corp,10.0.0.0/8,big", "a number such as 26"},
		"uneven":          {"domain,prefix\ncorp", "cannot be read"},
		"too many":        {"domain,prefix\n" + strings.Repeat("corp,10.0.0.0/8\n", MaxNetSteps+1), "up to 5000 lines"},
		"open quote":      {"domain,prefix\ncorp,\"10.0.0.0/8", "cannot be read"},
		"odd field title": {"domain,prefix,field.a|b\ncorp,,x", "unknown column"},
	} {
		if _, err := ReadNetSheet(tc.sheet); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Compare the free space and the choice of the next network with a count of
// single addresses.
func TestNetworkGapsByEnumeration(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		n := planned(t, "domain,prefix,kind\nd,,domain\nd,192.0.2.0/24,container")
		used := [256]bool{}
		for range r.IntN(12) {
			bits := 25 + r.IntN(8)
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(256))}), bits).Masked()
			e, err := n.Change([]NetStep{{Action: "add", Domain: "d", Prefix: p.String()}}, nil)
			if err != nil {
				continue
			}
			n = e.After()
			for i := range 1 << (32 - bits) {
				used[int(p.Addr().As4()[3])+i] = true
			}
		}
		root := netip.MustParsePrefix("192.0.2.0/24")
		free := [256]bool{}
		pieces := n.free("d", root, nil)
		for i, g := range pieces {
			if i > 0 && !pieces[i-1].Addr().Less(g.Addr()) {
				t.Fatal("the pieces are not in order", pieces)
			}
			for k := range 1 << (32 - g.Bits()) {
				free[int(g.Addr().As4()[3])+k] = true
			}
		}
		for i := range used {
			if used[i] == free[i] {
				t.Fatal("address", i, "is both used and free, or neither", list(n), pieces)
			}
		}
		// Two pieces of one size that form a larger block would be one piece.
		for _, a := range pieces {
			for _, b := range pieces {
				up := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
				if a != b && a.Bits() == b.Bits() && up.Contains(b.Addr()) {
					t.Fatal("not the fewest pieces", pieces)
				}
			}
		}
		bits := 25 + r.IntN(8)
		room := &finder{}
		got, err := room.next(n, "d", root, bits)
		if err != nil {
			t.Fatal(err)
		}
		ok := got.IsValid()
		smallest := 0
		for _, g := range pieces {
			if g.Bits() <= bits {
				smallest = max(smallest, g.Bits())
			}
		}
		if ok != (smallest > 0) || ok && !slices.ContainsFunc(pieces, func(g netip.Prefix) bool { return g.Bits() == smallest && g.Addr() == got.Addr() }) {
			t.Fatal(got, ok, pieces)
		}
		// What it remembers must equal what is really left, line after line.
		for i := 0; ok && i < 5; i++ {
			n.put(Block{Domain: "d", Prefix: got.String(), Kind: Subnet})
			if left := n.free("d", root, nil); !slices.Equal(left, room.free["d "+root.String()]) {
				t.Fatal("remembers", room.free, "but", left, "are free")
			}
			got, _ = room.next(n, "d", root, 25+r.IntN(8))
			ok = got.IsValid()
		}
		if room.looked != 1 {
			t.Fatal("worked out the free space again", room.looked)
		}
	}
}

// Splitting and merging again gives the first plan back.
func TestSplitThenMerge(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 100 {
		bits := 16 + r.IntN(8)
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r.IntN(256)), byte(r.IntN(256)), 0}), bits).Masked()
		n := planned(t, fmt.Sprintf("domain,prefix,kind,owner,vlan\nd,,domain,,\nd,%s,network,Team,7", p))
		split, err := n.Change([]NetStep{{Action: "split", Domain: "d", Prefix: p.String(), Length: bits + 1 + r.IntN(8)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		back, err := split.After().Change([]NetStep{{Action: "merge", Domain: "d", Prefix: p.String()}}, nil)
		if err != nil || Fingerprint(back.After().Blocks()) != Fingerprint(n.Blocks()) {
			t.Fatal(err, list(back.After()))
		}
	}
}

func event(kind, actor string, body any, at time.Time) WindowEvent {
	raw, _ := json.Marshal(body)
	return WindowEvent{Kind: kind, Actor: actor, Occurred: at, Body: raw}
}

func proposal(t *testing.T, n Networks, id, who, sheet string, held []Block) NetChange {
	t.Helper()
	e, err := n.Change(steps(t, sheet), held)
	if err != nil {
		t.Fatal(err)
	}
	c := NetChange{ID: id, Requester: who, Reason: "test", Summary: e.Summary, Rows: e.Rows, Near: e.Near}
	c.Revision = c.Seal()
	return c
}

func TestNetworkHistory(t *testing.T) {
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	first := proposal(t, Networks{}, "net-1", "anna", office, nil)
	events := []WindowEvent{event("net-proposed", "anna", first, now), event("net-approved", "ben", NetChange{ID: "net-1", Revision: first.Revision}, now)}
	n, changes, err := NetHistory(events)
	if err != nil || len(n.Blocks()) != 10 || changes[0].State != "approved" || changes[0].Decider != "ben" || changes[0].Decided == nil {
		t.Fatal(err, changes)
	}
	// An open request keeps its networks from everyone else.
	next := "action,domain,prefix,length,name\nnext,corp,10.20.0.0/16,24,%s"
	a := proposal(t, n, "net-2", "anna", fmt.Sprintf(next, "A"), nil)
	events = append(events, event("net-proposed", "anna", a, now))
	n, changes, err = NetHistory(events)
	if err != nil {
		t.Fatal(err)
	}
	held := Held(changes, "")
	b := proposal(t, n, "net-3", "carl", fmt.Sprintf(next, "B"), held)
	if a.Rows[0].After.Prefix != "10.20.2.0/24" || b.Rows[0].After.Prefix != "10.20.3.0/24" || len(Held(changes, "net-2")) != 0 {
		t.Error(a.Rows, b.Rows)
	}
	if _, err := n.Change(steps(t, "domain,prefix\ncorp,10.20.2.0/25"), held); err == nil || !strings.Contains(err.Error(), "another open request already asks for 10.20.2.0/24") {
		t.Error(err)
	}
	// A container around it does not collide.
	if _, err := n.Change(steps(t, "domain,prefix,kind\ncorp,10.20.2.0/23,container"), held); err != nil {
		t.Error(err)
	}
	// An edit elsewhere leaves the request valid. One beside its rights does not.
	other, _ := n.Change(steps(t, "action,domain,prefix,name\nedit,lab,10.20.0.0/24,New"), nil)
	team, _ := n.Change(steps(t, "action,domain,prefix,team\nedit,corp,10.20.0.0/16,carl"), nil)
	name, _ := n.Change(steps(t, "action,domain,prefix,name\nedit,corp,10.20.0.0/16,Berlin 2"), nil)
	if !a.Current(other.After()) || !a.Current(name.After()) || a.Current(team.After()) {
		t.Error("the prerequisites of a request are wrong")
	}
	// Two people edit the same entry. The second request would undo the first.
	rename := proposal(t, n, "net-5", "anna", "action,domain,prefix,name\nedit,corp,10.20.0.0/24,Renamed", nil)
	owner := proposal(t, n, "net-6", "carl", "action,domain,prefix,owner\nedit,corp,10.20.0.0/24,New owner", nil)
	renamed, err := n.With(rename.Rows)
	if err != nil || !owner.Current(n) || owner.Current(renamed) {
		t.Error("a second edit of the same entry stays valid", err)
	}
	gone, _ := n.Change(steps(t, "action,domain,prefix\nremove,corp,10.20.0.0/24"), nil)
	if owner.Current(gone.After()) {
		t.Error("an edit of a removed entry stays valid")
	}
	// Splitting depends on everything inside.
	split := proposal(t, n, "net-4", "anna", "action,domain,prefix,length\nsplit,corp,10.20.0.0/16,17", nil)
	inside, _ := n.Change(steps(t, "domain,prefix\ncorp,10.20.200.0/24"), nil)
	if split.Current(inside.After()) {
		t.Error("a new network inside does not stop a split")
	}
	withdrawn, _, err := NetHistory(append(slices.Clone(events), event("net-withdrawn", "ben", NetChange{ID: "net-2", Revision: a.Revision, Answer: "not needed"}, now)))
	if err != nil || Fingerprint(withdrawn.Blocks()) != Fingerprint(n.Blocks()) {
		t.Error(err)
	}
	altered := a
	altered.Requester = "carl"
	for name, bad := range map[string][]WindowEvent{
		"altered request":        append(slices.Clone(events[:2]), event("net-proposed", "anna", altered, now)),
		"stored twice":           append(slices.Clone(events), events[2]),
		"decided twice":          append(slices.Clone(events), events[1]),
		"other revision":         append(slices.Clone(events), event("net-approved", "ben", NetChange{ID: "net-2", Revision: first.Revision}, now)),
		"decision without it":    {events[1]},
		"unreadable":             {event("net-proposed", "anna", "text", now)},
		"rows against the rules": {events[0], events[1], event("net-proposed", "anna", bad(first, a), now), event("net-approved", "ben", NetChange{ID: "net-2", Revision: bad(first, a).Revision}, now)},
	} {
		if _, _, err := NetHistory(bad); err == nil {
			t.Error("accepted:", name)
		}
	}
}

// bad is a sealed request that puts a network into another one.
func bad(_, a NetChange) NetChange {
	x := *a.Rows[0].After
	x.Prefix = "10.20.0.0/28"
	a.Rows = []NetDiff{{After: &x}}
	a.Revision = a.Seal()
	return a
}

func TestNetworkRights(t *testing.T) {
	n := planned(t, office)
	team := func(who string) func(Block) bool {
		return func(b Block) bool { return slices.Contains(b.Team, who) }
	}
	for sheet, want := range map[string]bool{
		"action,domain,prefix,length\nnext,corp,10.20.0.0/16,24":              true,
		"action,domain,prefix,name\nedit,corp,10.20.1.0/24,X":                 true,
		"action,domain,prefix,name\nedit,corp,10.20.0.0/16,Mine":              false, // the container itself
		"action,domain,prefix,length\nsplit,corp,10.20.0.0/16,17":             false,
		"domain,prefix\ncorp,10.21.0.0/24":                                    false,
		"domain,prefix\ncorp,10.20.9.0/24\ncorp,10.21.0.0/24":                 false,
		"domain,prefix,kind,team\ncorp,10.20.8.0/22,container,carl":           true,
		"action,domain,prefix,name\nedit,lab,10.20.0.0/24,X":                  false, // the same prefix elsewhere
		"domain,prefix,name\nguest,,Guests\nguest,10.20.0.0/24,A new address": false,
	} {
		e, err := n.Change(steps(t, sheet), nil)
		if err != nil {
			t.Fatal(sheet, err)
		}
		if n.Allows(e.Rows, team("anna")) != want || n.Allows(e.Rows, team("carl")) {
			t.Error(sheet, "want", want)
		}
	}
	if n.Allows(nil, team("anna")) {
		t.Error("an empty change needs no right")
	}
}

// A sheet without a column says nothing about it. An empty cell clears a value.
func TestSetKeepsWhatTheSheetLeavesOut(t *testing.T) {
	n := planned(t, "domain,prefix,kind,name,owner,vlan,group,team,reviewers,field.room,field.cost,note\nd,,domain,,,,,,,,,\nd,10.0.0.0/8,container,Space,Net,,,ana,ben,,,Ours\nd,10.1.0.0/24,network,Desk,Net,20,hq,,,B2,4711,x\nd,10.2.0.0/24,reserved,Later,Net,,,,,,,")
	one := func(sheet, prefix string) Block {
		t.Helper()
		e, err := n.Change(steps(t, sheet), nil)
		if err != nil {
			t.Fatal(sheet, err)
		}
		b, _ := e.After().get("d", netip.MustParsePrefix(prefix))
		return b
	}
	if b := one("domain,prefix,name\nd,10.0.0.0/8,Room", "10.0.0.0/8"); b.Kind != Container || b.Name != "Room" || b.Owner != "Net" || b.Note != "Ours" || !slices.Equal(b.Team, []string{"ana"}) || !slices.Equal(b.Reviewers, []string{"ben"}) {
		t.Errorf("%+v", b)
	}
	if b := one("domain,prefix,name\nd,10.2.0.0/24,Much later", "10.2.0.0/24"); b.Kind != KeptFree {
		t.Errorf("%+v", b)
	}
	if b := one("domain,prefix,owner,field.room\nd,10.1.0.0/24,,B3", "10.1.0.0/24"); b.Owner != "" || b.VLAN != 20 || b.Group != "hq" || b.Fields["room"] != "B3" || b.Fields["cost"] != "4711" {
		t.Errorf("%+v", b)
	}
	if b := one("domain,prefix,field.room\nd,10.1.0.0/24,", "10.1.0.0/24"); len(b.Fields) != 1 || b.Fields["cost"] != "4711" {
		t.Errorf("%+v", b)
	}
	if b := one("domain,prefix,vlan,fields\nd,10.1.0.0/24,,", "10.1.0.0/24"); b.VLAN != 0 || b.Group != "" || b.Fields != nil {
		t.Errorf("%+v", b)
	}
	if b := one("domain,prefix,vlan\nd,10.1.0.0/24,30", "10.1.0.0/24"); b.VLAN != 30 || b.Group != "hq" {
		t.Errorf("%+v", b)
	}
}

func TestNamesThatDifferOnlyInCase(t *testing.T) {
	n := planned(t, "domain,prefix,kind,vlan,group\noffice,,domain,,\noffice,10.0.0.0/24,network,20,hq")
	for sheet, want := range map[string]string{
		"domain,prefix,kind\nOffice,,domain":                             "Office and office differ only in upper and lower case",
		"domain,prefix,vlan,group\noffice,10.0.1.0/24,20,HQ":             "hq and HQ differ only in upper and lower case",
		"domain,prefix,vlan,group\noffice,10.0.1.0/24,21,hq":             "",
		"action,domain,prefix,vlan,group\nedit,office,10.0.0.0/24,20,HQ": "",
	} {
		if _, err := n.Change(steps(t, sheet), nil); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Error(sheet, err)
		}
	}
}

func TestNetworkTrouble(t *testing.T) {
	scope := Scope{Tenant: "t", Site: "berlin", Domain: "corp", View: "internal", Prefix: "10.20.0.0/24", Zone: "lab.test.", Reverse: "0.20.10.in-addr.arpa.", SubnetID: 7}
	s := Snapshot{Scope: scope, Plan: []Assignment{{Address: "10.20.0.10", Name: "plotter.lab.test.", Device: "02:00:00:00:00:01"}},
		Network: DHCP{Pools: []string{"10.20.0.100-10.20.0.150"}, Options: map[string]string{"routers": "10.20.0.1"}, Leases: []Lease{{Address: "10.20.0.120", Device: "02:00:00:00:00:02"}}}}
	n := planned(t, office)
	change := func(sheet string) Networks {
		t.Helper()
		e, err := n.Change(steps(t, sheet), nil)
		if err != nil {
			t.Fatal(err)
		}
		return e.After()
	}
	split := change("action,domain,prefix,length\nsplit,corp,10.20.0.0/24,25")
	stop, notes := n.Trouble(split, s, nil, true)
	text := strings.Join(notes, " ")
	if len(stop) != 0 || !strings.Contains(text, "10.20.0.100-10.20.0.150 crosses a new border") || !strings.Contains(text, "router 10.20.0.1. These parts need their own: 10.20.0.128/25") {
		t.Error(stop, notes)
	}
	// The last address of the first half and the first one of the second.
	at := []Assignment{{Address: "10.20.0.127", Name: "scanner.lab.test."}, {Address: "10.20.0.128", Device: "02:00:00:00:00:03"}}
	if stop, _ = n.Trouble(split, s, at, false); len(stop) != 1 || strings.Contains(stop[0], "10.20.0.12") || !strings.Contains(stop[0], "2 addresses in use") {
		t.Error("someone without a role at the site sees its addresses", stop)
	}
	stop, _ = n.Trouble(split, s, at, true)
	if len(stop) != 1 || !strings.Contains(stop[0], "10.20.0.127 (scanner.lab.test), 10.20.0.128 (02:00:00:00:00:03)") {
		t.Error(stop)
	}
	gone := change("action,domain,prefix\nremove,corp,10.20.0.0/24")
	if stop, _ = n.Trouble(gone, s, nil, true); len(stop) != 1 || !strings.Contains(stop[0], "would be in no network") {
		t.Error(stop)
	}
	empty := s
	empty.Plan, empty.Network.Leases = nil, nil
	if stop, _ = n.Trouble(gone, empty, nil, true); len(stop) != 1 || !strings.Contains(stop[0], "Remove that site from the configuration of zonectl first") {
		t.Error(stop)
	}
	half := change("action,domain,prefix,length\nremove,corp,10.20.0.0/24,\nadd,corp,10.20.0.0/26,")
	if stop, _ = n.Trouble(half, s, nil, true); len(stop) != 1 || !strings.Contains(stop[0], "10.20.0.120 (02:00:00:00:00:02)") {
		t.Error(stop)
	}
	merged := change("action,domain,prefix,vlan\nmerge,corp,10.20.0.0/23,20")
	if stop, notes = n.Trouble(merged, s, nil, true); len(stop) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "serves only 10.20.0.0/24 of 10.20.0.0/23") {
		t.Error(stop, notes)
	}
	// Someone without a role at the site learns no device name.
	if stop, _ = n.Trouble(half, s, nil, false); len(stop) != 1 || !strings.Contains(stop[0], "1 address in use that would be in no network.") {
		t.Error(stop)
	}
	// Reserved space over a live network, which the plan does not even list.
	open := planned(t, "domain,prefix,kind\ncorp,,domain\ncorp,10.0.0.0/8,container")
	for prefix, want := range map[string]string{"10.20.0.0/24": "2 addresses in use in 10.20.0.0/24, which would be reserved: 10.20.0.10 (plotter.lab.test), 10.20.0.120 (02:00:00:00:00:02).", "10.20.0.192/26": "", "10.20.0.0/16": "2 addresses in use in 10.20.0.0/16"} {
		e, err := open.Change(steps(t, "domain,prefix,kind\ncorp,"+prefix+",reserved"), nil)
		if err != nil || !open.Concerns(e.After(), scope) {
			t.Fatal(prefix, err)
		}
		stop, notes := open.Trouble(e.After(), s, nil, true)
		if want == "" && (len(stop) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "10.20.0.192/26 in it would be reserved")) || want != "" && (len(stop) != 1 || !strings.Contains(stop[0], want)) {
			t.Error(prefix, stop, notes)
		}
		if e.After().Concerns(e.After(), scope) {
			t.Error("reserved space counts again and again")
		}
	}
	// Adding the network that a site already serves is no change for its devices.
	if (Networks{}).Concerns(n, scope) || !n.Concerns(split, scope) {
		t.Error("wrong sites are concerned")
	}
	// Details of the network, and changes elsewhere, concern no device.
	for _, sheet := range []string{"action,domain,prefix,name\nedit,corp,10.20.0.0/24,X", "action,domain,prefix\nremove,corp,10.20.1.0/24"} {
		if after := change(sheet); n.Concerns(after, scope) {
			t.Error(sheet)
		}
	}
	for name, tc := range map[string]struct {
		n    Networks
		want string
	}{
		"same": {n, ""}, "split": {split, "divides 10.20.0.0/24 into 10.20.0.0/25, 10.20.0.128/25"}, "merged": {merged, "serves only 10.20.0.0/24"},
		"gone": {gone, "has no network 10.20.0.0/24"}, "empty": {Networks{}, "routing domain corp"},
	} {
		if problem, action := tc.n.Mismatch(scope); (problem == "") != (tc.want == "") || !strings.Contains(problem, tc.want) || (action == "") != (problem == "") {
			t.Error(name, problem)
		}
	}
	for prefix, want := range map[string]string{"10.20.0.0/24": "254", "10.20.0.0/31": "2", "10.20.0.0/32": "1", "2001:db8::/64": "18446744073709551615"} {
		if Hosts(prefix) != want {
			t.Error(prefix, Hosts(prefix))
		}
	}
	for target, want := range map[string]string{"10.20.1.0/24": "", "10.20.4.0/24": "reserved 10.20.4.0/22", "10.20.0.0/25": "network 10.20.0.0/24", "10.20.0.0/22": "already divides"} {
		if problem, _ := n.Fits("corp", target, nil); (problem == "") != (want == "") || !strings.Contains(problem, want) {
			t.Error(target, problem)
		}
	}
	if problem, note := n.Fits("corp", "10.20.9.0/24", nil); problem != "" || !strings.Contains(note, "Add it before the change") {
		t.Error(problem, note)
	}
	for _, h := range []struct {
		block Block
		fits  bool
	}{{Block{Domain: "corp", Prefix: "10.20.8.0/22", Kind: KeptFree}, false}, {Block{Domain: "corp", Prefix: "10.20.9.0/26", Kind: Subnet}, false}, {Block{Domain: "corp", Prefix: "10.20.9.0/24", Kind: Subnet}, true}, {Block{Domain: "corp", Prefix: "10.20.8.0/22", Kind: Container}, true}, {Block{Domain: "lab", Prefix: "10.20.9.0/24", Kind: KeptFree}, true}} {
		if problem, _ := n.Fits("corp", "10.20.9.0/24", []Block{h.block}); (problem == "") != h.fits {
			t.Error(h.block, problem)
		}
	}
}

// used returns the processor time of this process. Wall-clock time would blame
// the code for everything else that runs on a busy machine.
func used(t *testing.T) time.Duration {
	t.Helper()
	var r syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &r); err != nil {
		t.Fatal(err)
	}
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

func TestLargeNetworkPlan(t *testing.T) {
	var b strings.Builder
	b.WriteString("domain,prefix,kind,name\nd,,domain,\nd,10.0.0.0/8,container,\n")
	for i := range 4000 {
		fmt.Fprintf(&b, "d,10.%d.%d.0/24,network,Net %d\n", i/256, i%256, i)
	}
	start := used(t)
	n := planned(t, b.String())
	e, err := n.Change(steps(t, "action,domain,prefix,length\nnext,d,10.0.0.0/8,24"), nil)
	if err != nil || e.Rows[0].After.Prefix != "10.15.160.0/24" {
		t.Fatal(err, e.Rows)
	}
	if view := n.View(func(Block) bool { return true }); len(view) != 4002 || view[1].Percent != 6 {
		t.Error(len(view), view[1])
	}
	if took := used(t) - start; took > patience*10*time.Second {
		t.Error("4000 networks took", took)
	}
	// Many requests for the next network in one very full container.
	big := Networks{map[string][]netEntry{"d": {{b: Block{Domain: "d", Kind: RoutingDomain}}}}}
	root := netip.MustParsePrefix("10.0.0.0/8")
	big.domains["d"] = append(big.domains["d"], netEntry{root, Block{Domain: "d", Prefix: root.String(), Kind: Container}})
	for i := range 60000 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
		big.domains["d"] = append(big.domains["d"], netEntry{p, Block{Domain: "d", Prefix: p.String(), Kind: Subnet}})
	}
	// The largest sheet that zonectl takes must stay far below the time limit of
	// a request.
	sheet := "action,domain,prefix,length\n" + strings.Repeat("next,d,10.0.0.0/8,24\n", MaxNetSteps)
	start = used(t)
	if _, err := big.Change(steps(t, sheet), nil); err != nil {
		t.Fatal(err)
	}
	took := used(t) - start
	t.Log(MaxNetSteps, "times the next network among 60000:", took)
	mixed := "action,domain,prefix,length,name\n" + strings.Repeat("next,d,10.0.0.0/8,24,\nedit,d,10.0.0.0/8,,x\n", maxLooks+1)
	if _, err := big.Change(steps(t, mixed), nil); err == nil || !strings.Contains(err.Error(), "Put its lines with next together") {
		t.Error("no limit for sheets that search again and again", err)
	}
	if took > patience*10*time.Second {
		t.Error("too slow", took)
	}
}

func TestTooManyNetworkSearchesRejectWholeSheet(t *testing.T) {
	plan := planned(t, "domain,prefix,kind\nd,,domain\nd,10.0.0.0/8,container\n")
	head := "action,domain,prefix,length,name\n"
	pair := "next,d,10.0.0.0/8,24,\nedit,d,10.0.0.0/8,,x\n"
	atLimit := head + strings.Repeat(pair, maxLooks)
	if _, err := plan.Change(steps(t, atLimit), nil); err != nil {
		t.Fatal(err)
	}
	over := steps(t, atLimit+pair)
	got, err := plan.Change(over, nil)
	if err == nil || !strings.HasPrefix(err.Error(), fmt.Sprintf("line %d: this sheet looks for free space too often", over[len(over)-2].Line)) {
		t.Fatal(err)
	}
	if len(got.Summary) != 0 || len(got.After().Blocks()) != 0 {
		t.Fatalf("simulated %d steps and returned a partial plan before rejecting the search count", len(got.Summary))
	}
}

func TestSearchCountUsesCanonicalPrefixesAndRoutingDomains(t *testing.T) {
	var sheet []NetStep
	for i := range maxLooks {
		d := fmt.Sprintf("d%d", i)
		sheet = append(sheet,
			NetStep{Action: "next", Domain: d, Prefix: "2001:db8::/32", Length: 48},
			NetStep{Action: "next", Domain: d, Prefix: "2001:0db8:0:0::/32", Length: 64})
	}
	if err := checkSearchCount(sheet); err != nil {
		t.Fatal(err)
	}
	sheet = append(sheet, NetStep{Line: 1000, Action: "next", Domain: "d0", Prefix: "2001:db9::/32", Length: 48})
	if err := checkSearchCount(sheet); err == nil || !strings.Contains(err.Error(), "line 1000:") {
		t.Fatal(err)
	}
}
