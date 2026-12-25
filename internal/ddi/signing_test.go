// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// version is one state of something that caches keep for ttl after it changed.
type version struct {
	what     []string
	from, to time.Time
}

// world is a zone with two name servers, two parent servers and caches.
type world struct {
	t                     *testing.T
	now                   time.Time
	engine                []SigningKey
	served                [2][]SigningKey
	parents               [2][]string
	keyTTL, dataTTL, dsTT uint32
	ds, keys, data        []version // data is signed by these keys
	made                  int
	events                []WindowEvent
	dispatches            int
}

func worldKey(n int) SigningKey {
	return SigningKey{ID: fmt.Sprint(n), Role: "csk", Algorithm: 13, Active: true, Published: true, DS: fmt.Sprintf("%d 13 2 %064X", 1000+n, n)}
}

func newWorld(t *testing.T, signed bool) *world {
	w := &world{t: t, now: time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC), keyTTL: 300, dataTTL: 3600, dsTT: 900}
	if signed {
		w.made = 1
		w.engine = []SigningKey{worldKey(1)}
		w.parents = [2][]string{{worldKey(1).DS}, {worldKey(1).DS}}
	}
	w.served = [2][]SigningKey{w.engine, w.engine}
	w.note()
	return w
}

// note keeps every version that a cache could have read.
func (w *world) note() {
	add := func(list *[]version, what []string, ttl uint32) {
		if n := len(*list); n > 0 {
			last := &(*list)[n-1]
			if slices.Equal(last.what, what) {
				last.to = w.now.Add(time.Duration(ttl) * time.Second)
				return
			}
		}
		*list = append(*list, version{slices.Clone(what), w.now, w.now.Add(time.Duration(ttl) * time.Second)})
	}
	for _, p := range w.parents {
		add(&w.ds, p, w.dsTT)
	}
	for _, s := range w.served {
		add(&w.keys, keyNames(s), w.keyTTL)
		add(&w.data, keyNames(s), w.dataTTL)
	}
}

// pass lets time go by, second by second where it matters.
func (w *world) pass(d time.Duration) {
	w.note()
	w.now = w.now.Add(d)
	w.note()
}

func (w *world) look() SignedZone {
	z := SignedZone{Writes: true, Keys: slices.Clone(w.engine), LongestTTL: w.dataTTL, Check: DomainCheck{Name: "lab.test."}}
	secure, any := true, false
	for i, p := range w.parents {
		view := ParentView{Server: fmt.Sprint("parent ", i), Delegated: true, DS: p}
		if len(p) > 0 {
			view.DSTTL = w.dsTT
		}
		z.Check.Parents = append(z.Check.Parents, view)
		any = any || len(p) > 0
		for _, s := range w.served {
			secure = secure && slices.ContainsFunc(p, func(ds string) bool { return slices.Contains(keyNames(s), ds) })
		}
	}
	for i, s := range w.served {
		names := keyNames(s)
		z.Check.Servers = append(z.Check.Servers, ServerView{Server: fmt.Sprint("server ", i), Published: names, Signing: names, Data: names, Matched: names, KeyTTL: w.keyTTL})
	}
	switch {
	case !any:
		z.Check.Validation = Insecure
	case secure:
		z.Check.Validation = Secure
	default:
		z.Check.Validation = Bogus
	}
	return z
}

func (w *world) change() KeyChange {
	w.t.Helper()
	list, err := KeyHistory(w.events)
	if err != nil {
		w.t.Fatal(err)
	}
	return list[0]
}

func (w *world) event(kind string, c KeyChange) {
	c.ID, c.Revision = "key-0001", w.events[0].body(w.t).Revision
	w.events = append(w.events, event(kind, "netops", c, w.now))
}

func (e WindowEvent) body(t *testing.T) KeyChange {
	list, err := KeyHistory([]WindowEvent{e})
	if err != nil {
		t.Fatal(err)
	}
	return list[0]
}

func (w *world) ask(kind string) {
	w.t.Helper()
	c, err := NewKeyChange("key-0001", "lab.test.", kind, "test", "anna", w.look())
	if err != nil {
		w.t.Fatal(kind, err)
	}
	w.events = []WindowEvent{event("key-proposed", "anna", c, w.now)}
	w.event("key-approved", KeyChange{})
}

// step takes whatever is due and tells what it was.
func (w *world) step() string {
	w.t.Helper()
	c := w.change()
	z := w.look()
	if ttl := c.Names(z); ttl > c.Seen {
		w.event("key-seen", KeyChange{Seen: ttl})
	}
	s := c.Next(z, w.now)
	switch s.Do {
	case "add":
		w.made++
		w.event("key-dispatch", KeyChange{Known: keyNames(w.engine)})
		k := worldKey(w.made)
		w.engine = append(slices.Clone(w.engine), k)
		w.event("key-added", KeyChange{New: &k})
	case "remove", "back":
		w.event("key-dispatch", KeyChange{})
		gone := c.Old
		if s.Do == "back" {
			gone = []SigningKey{*c.New}
		}
		w.engine = slices.DeleteFunc(slices.Clone(w.engine), func(k SigningKey) bool { return slices.Contains(keyNames(gone), k.DS) })
	case "gone":
		w.event("key-undone", KeyChange{})
	case "":
		if s.Until != nil {
			w.pass(s.Until.Sub(w.now) - time.Second)
			if early := w.change().Next(w.look(), w.now); early.Do != "" {
				w.t.Fatal("too early:", early)
			}
			w.pass(time.Second)
			return "wait"
		}
		if s.Needs {
			// One parent server is slower than the other.
			w.parents[0] = s.Parent
			w.note()
			if half := w.change().Next(w.look(), w.now); half.Do != "" {
				w.t.Fatal("went on while the parent servers differ:", half)
			}
			w.pass(time.Minute)
			w.parents[1] = s.Parent
			w.note()
			return "parent"
		}
		for i, served := range w.served {
			if !slices.Equal(keyNames(served), keyNames(w.engine)) {
				w.pass(time.Duration(i) * time.Minute) // the second name server copies the zone later
				w.served[i] = w.engine
				w.note()
				return "copy"
			}
		}
		return "stuck: " + s.Text
	default:
		w.event("key-"+s.Do, KeyChange{Until: s.Until})
	}
	w.note()
	return s.Do
}

// safe looks for a moment at which some cache could hold a DS record together
// with keys or data that do not fit it.
func (w *world) safe() {
	w.t.Helper()
	w.note()
	for _, d := range w.ds {
		if len(d.what) == 0 {
			continue
		}
		for name, list := range map[string][]version{"keys": w.keys, "data": w.data} {
			for _, k := range list {
				if !d.from.Before(k.to) || !k.from.Before(d.to) {
					continue
				}
				if !slices.ContainsFunc(d.what, func(ds string) bool { return slices.Contains(k.what, ds) }) {
					w.t.Errorf("DS %v (%s to %s) with %s %v (%s to %s)", tags(d.what), d.from.Format(time.TimeOnly), d.to.Format(time.TimeOnly), name, tags(k.what), k.from.Format(time.TimeOnly), k.to.Format(time.TimeOnly))
				}
			}
		}
	}
}

func (w *world) finish() []string {
	w.t.Helper()
	var steps []string
	for w.change().Open() {
		if len(steps) > 40 {
			w.t.Fatal("no end:", steps)
		}
		steps = append(steps, w.step())
		if strings.HasPrefix(steps[len(steps)-1], "stuck") {
			w.t.Fatal(steps)
		}
	}
	return steps
}

func TestKeyChangesNeverBreakTheChain(t *testing.T) {
	for kind, want := range map[string]string{
		"sign":   "add copy copy served wait parent verified",
		"roll":   "add copy copy served wait parent delegated wait remove removed copy copy verified",
		"unsign": "parent delegated wait remove removed copy copy verified",
	} {
		w := newWorld(t, kind != "sign")
		w.ask(kind)
		if got := strings.Join(w.finish(), " "); got != want {
			t.Errorf("%s: %s", kind, got)
		}
		w.safe()
		final := map[string]int{"sign": 1, "roll": 1, "unsign": 0}[kind]
		if c := w.change(); c.State != "verified" || len(w.engine) != final || w.look().Check.Validation != map[string]string{"sign": Secure, "roll": Secure, "unsign": Insecure}[kind] {
			t.Error(kind, c.State, w.engine)
		}
	}
}

// Whenever the operator stops, the zone comes back to where it was.
func TestStoppedKeyChangesReturnSafely(t *testing.T) {
	for _, kind := range []string{"sign", "roll", "unsign"} {
		for after := 1; ; after++ {
			w := newWorld(t, kind != "sign")
			first := keyNames(w.engine)
			parent := slices.Clone(w.parents[0])
			w.ask(kind)
			for range after {
				w.step()
			}
			c := w.change()
			if !c.Open() || c.Step == "removed" || len(w.engine) == 1 && c.Step == "delegated" && kind == "roll" || kind == "unsign" && len(w.engine) == 0 {
				break
			}
			if c.State != "working" {
				continue
			}
			w.event("key-stopping", KeyChange{Answer: "test"})
			steps := w.finish()
			w.safe()
			if c = w.change(); c.State != "stopped" || !slices.Equal(keyNames(w.engine), first) || !slices.Equal(w.parents[0], parent) || !slices.Equal(w.parents[1], parent) {
				t.Errorf("%s stopped after %d: %s %v %v %v", kind, after, c.State, steps, w.engine, w.parents)
			}
			if t.Failed() {
				t.Fatal(kind, after, steps)
			}
		}
	}
}

func TestKeyChangeHolds(t *testing.T) {
	start := func(kind string, steps int) *world {
		w := newWorld(t, kind != "sign")
		w.ask(kind)
		for range steps {
			w.step()
		}
		return w
	}
	for name, tc := range map[string]struct {
		kind  string
		steps int
		spoil func(*world, *SignedZone)
		want  string
	}{
		"silent parent":          {"roll", 0, func(_ *world, z *SignedZone) { z.Check.Parents[1].Problem = "No answer." }, "The parent server parent 1 cannot be read"},
		"silent name server":     {"roll", 2, func(_ *world, z *SignedZone) { z.Check.Servers[1].Problem = "No answer." }, "The name server server 1 cannot be read"},
		"no delegation":          {"roll", 0, func(_ *world, z *SignedZone) { z.Check.Parents[0].Delegated = false }, "does not delegate this zone"},
		"keys unreadable":        {"roll", 0, func(_ *world, z *SignedZone) { z.KeyProblem = "PowerDNS unavailable." }, "The keys cannot be read"},
		"refused by validators":  {"roll", 3, func(_ *world, z *SignedZone) { z.Check.Validation = Bogus }, "The DS record fits, so check the signatures"},
		"wrong DS at the parent": {"roll", 3, func(w *world, _ *SignedZone) { w.parents = [2][]string{{worldKey(9).DS}, {worldKey(9).DS}} }, "The parent zone must publish " + worldKey(1).DS + " and " + worldKey(2).DS},
		"foreign key":            {"roll", 1, func(w *world, _ *SignedZone) { w.engine = append(w.engine, worldKey(9)) }, "Someone else changed the keys. The DNS server has 1001, 1002, 1009, and this change expects 1001, 1002"},
		"lost key":               {"roll", 3, func(w *world, _ *SignedZone) { w.engine = w.engine[1:] }, "Someone else changed the keys"},
		"missing signatures": {"roll", 3, func(w *world, z *SignedZone) {
			w.served = [2][]SigningKey{w.engine, w.engine}
			z.Check.Servers[1].Data = nil
		}, "does not give signatures of the key 1002 yet"},
		"parent too early":        {"roll", 4, func(w *world, _ *SignedZone) { w.parents = [2][]string{{worldKey(2).DS}, {worldKey(2).DS}} }, "The parent zone changed too early"},
		"no validator":            {"roll", 0, func(_ *world, z *SignedZone) { z.Check.Validation = "" }, "No validating resolver confirms this zone now"},
		"validator not yet there": {"sign", 6, func(_ *world, z *SignedZone) { z.Check.Validation = Insecure }, "The validating resolver does not confirm it yet (insecure)"},
		"parent changed":          {"sign", 0, func(w *world, _ *SignedZone) { w.parents = [2][]string{{worldKey(9).DS}, {worldKey(9).DS}} }, "Validating resolvers refuse this zone now"},
		"parent went back":        {"roll", 7, func(w *world, _ *SignedZone) { w.parents = [2][]string{{worldKey(1).DS}, {worldKey(1).DS}} }, "The DS records at the parent changed again"},
	} {
		w := start(tc.kind, tc.steps)
		z := w.look()
		tc.spoil(w, &z)
		if fresh := w.look(); z.Check.Parents[0].Delegated && z.Check.Parents[1].Problem == "" && z.Check.Servers[1].Problem == "" && z.KeyProblem == "" && z.Check.Validation == start(tc.kind, tc.steps).look().Check.Validation && z.Check.Servers[1].Data != nil {
			z = fresh
		}
		if s := w.change().Next(z, w.now); s.Do != "" || !strings.Contains(s.Text, tc.want) {
			t.Errorf("%s: %q %q, want %q", name, s.Do, s.Text, tc.want)
		}
	}
}

// An answer that got lost never leads to a second key or a second removal.
func TestKeyChangeFindsLostAnswers(t *testing.T) {
	w := newWorld(t, true)
	w.ask("roll")
	w.event("key-dispatch", KeyChange{Known: keyNames(w.engine)})
	k := worldKey(2)
	w.engine = append(w.engine, k)
	if s := w.change().Next(w.look(), w.now); s.Do != "add" || !strings.Contains(s.Text, "no clear answer") {
		t.Fatal(s)
	}
	w.event("key-added", KeyChange{New: &k})
	for w.change().Step != "delegated" {
		w.step()
	}
	w.step()
	w.event("key-dispatch", KeyChange{})
	w.engine = w.engine[1:]
	if s := w.change().Next(w.look(), w.now); s.Do != "removed" {
		t.Fatal(s)
	}
}

// Two keys can share the short number. A parent zone that still names the old
// one in another kind of digest must not pass for the new one.
func TestKeysWithTheSameNumber(t *testing.T) {
	w := newWorld(t, true)
	old := SigningKey{ID: "1", Role: "csk", Algorithm: 13, Active: true, Published: true, DS: "100 13 2 AAAA", Digests: []string{"100 13 2 AAAA", "100 13 4 CCCC"}}
	w.engine, w.served = []SigningKey{old}, [2][]SigningKey{{old}, {old}}
	w.parents = [2][]string{{"100 13 4 CCCC"}, {"100 13 4 CCCC"}}
	look := func() SignedZone {
		z := w.look()
		z.Check.Validation = Secure
		return z
	}
	c, err := NewKeyChange("key-0001", "lab.test.", "roll", "test", "anna", look())
	if err != nil {
		t.Fatal(err)
	}
	fresh := old
	fresh.ID, fresh.DS, fresh.Digests = "2", "100 13 2 BBBB", []string{"100 13 2 BBBB", "100 13 4 DDDD"}
	c.State, c.Step, c.New = "working", "served", &fresh
	w.engine, w.served = []SigningKey{old, fresh}, [2][]SigningKey{{old, fresh}, {old, fresh}}
	if s := c.Next(look(), w.now); !s.Needs || c.Names(look()) != 0 {
		t.Fatalf("took the old DS record for the new one: %+v", s)
	}
	w.parents = [2][]string{{"100 13 4 DDDD"}, {"100 13 4 DDDD"}}
	if s := c.Next(look(), w.now); s.Do != "delegated" || c.Names(look()) == 0 {
		t.Fatalf("%+v", s)
	}
}

// Once an old key is gone, stopping cannot lead back. The change then ends
// forward instead of being stuck.
func TestStopDuringTheRemoval(t *testing.T) {
	for _, left := range [][]int{{2}, {2, 1}} {
		w := newWorld(t, true)
		two := worldKey(1)
		zsk := worldKey(7)
		zsk.Role = "zsk"
		w.engine, w.served, w.made = []SigningKey{two, zsk}, [2][]SigningKey{{two, zsk}, {two, zsk}}, 1
		w.ask("roll")
		for w.change().Step != "delegated" {
			w.step()
		}
		w.step()
		w.event("key-dispatch", KeyChange{})
		w.engine = nil
		for _, n := range left {
			w.engine = append(w.engine, worldKey(n))
		}
		w.event("key-stopping", KeyChange{Answer: "too late"})
		w.finish()
		if c := w.change(); c.State != "verified" || len(w.engine) != 1 || w.engine[0].DS != worldKey(2).DS {
			t.Errorf("%v: %+v %v", left, c, w.engine)
		}
	}
}

// Someone may have named the new key at the parent between two looks.
func TestStopWaitsForUnseenDelegation(t *testing.T) {
	// Without any earlier DS record, nothing tells how long one can last.
	for kind, least := range map[string]time.Duration{"roll": 900 * time.Second, "sign": time.Hour} {
		w := newWorld(t, kind == "roll")
		w.ask(kind)
		for w.change().Step != "served" {
			w.step()
		}
		early := len(w.events)
		w.event("key-stopping", KeyChange{Answer: "early"})
		w.step()
		if c := w.change(); c.Told || c.Until != nil {
			t.Fatalf("waits although nobody was told to change the parent: %+v", c)
		}
		w.events = w.events[:early]
		w.step() // the wait
		w.event("key-stopping", KeyChange{Answer: "late"})
		w.step()
		if c := w.change(); !c.Told || c.Until == nil || c.Until.Sub(w.now) < least || c.Until.Sub(w.now) > least+2*time.Second {
			t.Fatalf("%s: %+v", kind, c)
		}
	}
}

func TestKeyChangeRefusals(t *testing.T) {
	old := worldKey(1)
	idle, weak, other := old, old, worldKey(3)
	idle.Active, weak.Algorithm, other.Algorithm = false, 5, 8
	for name, tc := range map[string]struct {
		kind string
		keys []SigningKey
		ds   []string
		want string
	}{
		"signed already":    {"sign", []SigningKey{old}, []string{old.DS}, "has keys already"},
		"stale DS":          {"sign", nil, []string{old.DS}, "Remove them there first"},
		"nothing to roll":   {"roll", nil, nil, "is not signed"},
		"idle key":          {"roll", []SigningKey{idle}, []string{old.DS}, "is not in use"},
		"weak algorithm":    {"roll", []SigningKey{weak}, []string{old.DS}, "no longer safe"},
		"mixed":             {"roll", []SigningKey{old, other}, []string{old.DS}, "different algorithms"},
		"broken now":        {"roll", []SigningKey{old}, []string{other.DS}, "Repair that before you replace the key. The parent zone must publish " + old.DS},
		"no DS":             {"roll", []SigningKey{old}, nil, "The parent zone has no DS record"},
		"nothing to unsign": {"unsign", nil, nil, "is not signed"},
		"unknown":           {"turn", nil, nil, "choose sign, roll or unsign"},
	} {
		w := newWorld(t, false)
		w.engine, w.served, w.parents = tc.keys, [2][]SigningKey{tc.keys, tc.keys}, [2][]string{tc.ds, tc.ds}
		if _, err := NewKeyChange("key-0001", "lab.test.", tc.kind, "x", "anna", w.look()); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeyHistoryRefusesDisorder(t *testing.T) {
	w := newWorld(t, false)
	w.ask("sign")
	first, approved := w.events[0], w.events[1]
	altered := first.body(t)
	altered.Reason = "other"
	w.event("key-verified", KeyChange{})
	done := w.events[2]
	w.event("key-added", KeyChange{})
	for name, list := range map[string][]WindowEvent{
		"altered": {event("key-proposed", "anna", altered, w.now)}, "twice": {first, first}, "no request": {approved}, "approved twice": {first, approved, approved}, "before the approval": {first, w.events[3]}, "after the end": {first, approved, done, w.events[3]}, "work after a cancellation": {first, event("key-cancelled", "anna", KeyChange{ID: "key-0001", Revision: first.body(t).Revision}, w.now), event("key-dispatch", "netops", KeyChange{ID: "key-0001", Revision: first.body(t).Revision}, w.now)},
	} {
		if _, err := KeyHistory(list); err == nil {
			t.Error("accepted:", name)
		}
	}
	if got := DSRows("lab.test.", []string{"1 13 2 AB"}); got != "action,name,type,ttl,value\nset,lab.test.,DS,,1 13 2 AB\n" {
		t.Error(got)
	}
	if got := DSRows("lab.test.", nil); !strings.HasSuffix(got, "delete,lab.test.,DS,,\n") {
		t.Error(got)
	}
}
