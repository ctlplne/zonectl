// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompareZonesNeverOverwrites(t *testing.T) {
	r := func(name, typ string, values ...string) Record {
		return Record{Zone: "lab.test.", Name: name, Type: typ, TTL: 60, Values: values}
	}
	alias, disabled, noted := r("lb.lab.test.", "A", "192.0.2.1"), r("off.lab.test.", "A"), r("note.lab.test.", "TXT", `"a  b"`)
	alias.Policy, disabled.Disabled, noted.HasComments = "alias", []string{"192.0.2.9"}, true
	other := r("ttl.lab.test.", "A", "192.0.2.4")
	other.TTL = 300
	from := []Record{r("lab.test.", "SOA", "x"), r("lab.test.", "NS", "ns.lab.test."), r("a.lab.test.", "A", "192.0.2.2", "192.0.2.3"), r("same.lab.test.", "MX", "10 Mail.lab.test."), r("diff.lab.test.", "A", "192.0.2.5"),
		alias, disabled, noted, r("odd.lab.test.", "TYPE65400", `\# 1 00`), r("www.lab.test.", "CNAME", "a.lab.test."), r("sub.lab.test.", "NS", "ns.sub.lab.test."), r("ttl.lab.test.", "A", "192.0.2.4")}
	to := []Record{r("lab.test.", "SOA", "y"), r("lab.test.", "NS", "ns.new."), r("same.lab.test.", "MX", "10 mail.lab.test."), r("diff.lab.test.", "A", "192.0.2.6"), r("www.lab.test.", "TXT", `"taken"`), r("only.lab.test.", "A", "192.0.2.7"), other}
	rows := CompareZones(from, to, func(typ string) bool { return typ != "TYPE65400" })
	want := map[string]string{"lab.test. SOA": "target", "lab.test. NS": "target", "a.lab.test. A": "missing", "same.lab.test. MX": "same", "diff.lab.test. A": "different", "lb.lab.test. A": "review", "off.lab.test. A": "review",
		"note.lab.test. TXT": "missing", "odd.lab.test. TYPE65400": "review", "www.lab.test. CNAME": "different", "www.lab.test. TXT": "extra", "sub.lab.test. NS": "missing", "only.lab.test. A": "extra", "ttl.lab.test. A": "different"}
	if len(rows) != len(want) {
		t.Fatal(rows)
	}
	for _, x := range rows {
		if x.Values == nil {
			t.Error("null values for", x.Name)
		}
		if want[x.Name+" "+x.Type] != x.State || x.State != "same" && x.State != "missing" && x.Note == "" {
			t.Errorf("%s %s is %s: %s", x.Name, x.Type, x.State, x.Note)
		}
	}
	steps := MoveSteps(rows)
	if len(steps) != 3 || steps[0].Type != "A" || steps[1].Values[0] != `"a  b"` {
		t.Fatal(steps)
	}
	scope := Scope{Site: "bench"}
	revision := MoveRevision(scope, "old", "new", rows)
	to[0].Values = []string{"z"}
	if MoveRevision(scope, "old", "new", CompareZones(from, to, func(typ string) bool { return typ != "TYPE65400" })) != revision {
		t.Fatal("a new serial number changed the revision")
	}
	from[2].Values = from[2].Values[:1]
	changed := CompareZones(from, to, func(string) bool { return true })
	if MoveRevision(scope, "old", "new", changed) == revision {
		t.Fatal("a changed value kept the revision")
	}
	m := ZoneMove{Steps: steps}
	if _, err := m.Remaining(changed); err == nil || !strings.Contains(err.Error(), "a.lab.test. A") {
		t.Fatal("copied a value nobody approved", err)
	}
}

func TestMoveHistory(t *testing.T) {
	set := func(n string) MoveSet {
		return MoveSet{Zone: "lab.test.", Name: n, Type: "A", TTL: 60, Values: []string{"192.0.2.1"}}
	}
	event := func(kind, actor string, v any) WindowEvent {
		raw, _ := json.Marshal(v)
		return WindowEvent{Kind: kind, Actor: actor, Occurred: time.Now(), Body: raw}
	}
	list, err := Moves([]WindowEvent{
		event("move-proposed", "ops", ZoneMove{Revision: "r1", From: "old", To: "new", Steps: []MoveSet{set("a."), set("b.")}}),
		event("move-approved", "boss", map[string]string{"Revision": "r1"}),
		event("move-step", "ops", map[string]any{"Revision": "r1", "Keys": []string{set("a.").Key()}}),
		event("move-proposed", "ops", ZoneMove{Revision: "r2", From: "old", To: "new", Steps: []MoveSet{set("b."), set("c.")}}),
		event("move-approved", "boss", map[string]string{"Revision": "r2"}),
		event("move-step", "ops", map[string]any{"Revision": "r2", "Keys": []string{set("b.").Key()}}),
	})
	if err != nil || len(list) != 2 || list[1].State != "approved" || list[1].Approver != "boss" {
		t.Fatal(list, err)
	}
	row := func(n string, values ...string) MoveRow {
		return MoveRow{Zone: "lab.test.", Name: n, Type: "A", Target: values, TargetTTL: 60}
	}
	// c. was never sent, so it belongs to someone else even though it is equal.
	remove, kept := Together(list).Undo([]MoveRow{row("a.", "192.0.2.1"), row("b.", "192.0.2.99"), row("c.", "192.0.2.1")})
	if len(remove) != 1 || remove[0].Name != "a." || len(kept) != 1 || kept[0] != "b. A" {
		t.Fatal(remove, kept)
	}
	// What a withdrawal leaves behind is known as long as it is there.
	list, err = Moves([]WindowEvent{
		event("move-proposed", "ops", ZoneMove{Revision: "r1", From: "old", To: "new", Steps: []MoveSet{set("a."), set("b.")}}),
		event("move-withdrawn", "ops", map[string]any{"Revision": "r1", "Stays": []string{"a. A", "b. A"}}),
	})
	if err != nil || list[0].State != "withdrawn" {
		t.Fatal(list, err)
	}
	if left := list[0].Left([]MoveRow{row("a.", "192.0.2.7"), {Name: "b.", Type: "A", Values: []string{"192.0.2.1"}}, row("c.", "192.0.2.1")}); !slices.Equal(left, []string{"a. A"}) {
		t.Fatal(left)
	}
	if _, err := Moves([]WindowEvent{event("move-approved", "boss", map[string]string{"Revision": "r1"})}); err == nil {
		t.Fatal("accepted an approval without a proposal")
	}
}

// A zone can leave the list while a move is under way. What the move created there
// must not be forgotten.
func TestMoveInAZoneThatLeftTheList(t *testing.T) {
	step := func(zone, name string) MoveSet {
		return MoveSet{Zone: zone, Name: name, Type: "A", TTL: 60, Values: []string{"192.0.2.1"}}
	}
	m := ZoneMove{Steps: []MoveSet{step("lab.test.", "a.lab.test."), step("extra.test.", "b.extra.test."), step("later.test.", "c.later.test.")}}
	m.Sent = []string{m.Steps[0].Key(), m.Steps[1].Key()}
	if lost := m.Beyond([]string{"lab.test.", "extra.test."}); len(lost) > 0 {
		t.Error(lost)
	}
	if lost := m.Beyond([]string{"lab.test."}); !slices.Equal(lost, []string{"extra.test."}) {
		t.Error(lost)
	}
}
