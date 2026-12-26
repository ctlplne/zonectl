// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWithdrawalRequiresExactSet(t *testing.T) {
	r := Record{Zone: scope.Zone, Name: "printer.lab.test.", Type: "A", Values: []string{"192.0.2.50", "192.0.2.89"}, TTL: PublishTTL}
	m, e := removal([]Record{r}, r.Name, "A", r.Values[0], PublishTTL)
	if e != nil || len(m.After) != 1 || m.After[0] != "192.0.2.89" {
		t.Fatal(m, e)
	}
	if done, e := m.Match([]Record{r}); e != nil || done {
		t.Fatal(done, e)
	}
	if done, e := m.Match([]Record{m.Updated()}); e != nil || !done {
		t.Fatal(done, e)
	}
	bad := r
	bad.Values = append(bad.Values, "192.0.2.90")
	if _, e := m.Match([]Record{bad}); e == nil {
		t.Fatal("stale removal allowed")
	}
	// The server may list the same values in another order.
	other := r
	other.Values = []string{r.Values[1], r.Values[0]}
	if done, e := m.Match([]Record{other}); e != nil || done {
		t.Fatal("the order of the values matters", done, e)
	}
	bad = r
	bad.Values, bad.Disabled = r.Values[1:], r.Values[:1]
	if _, e := m.Match([]Record{bad}); e == nil {
		t.Fatal("a disabled value counts as removed")
	}
	// Once our value is gone, the others may do with the name what they like.
	for _, left := range [][]Record{nil, {{Zone: r.Zone, Name: r.Name, Type: "A", Values: []string{"192.0.2.91"}, TTL: 77}}, {{Zone: r.Zone, Name: r.Name, Type: "CNAME", Values: []string{"new.lab.test."}, TTL: 60}}} {
		if done, e := m.Match(left); e != nil || !done {
			t.Fatal("a change of the others stopped the removal", left, e)
		}
	}
	if _, e := removal([]Record{r}, r.Name, "A", r.Values[0], 3600); e == nil {
		t.Fatal("a record with another lifetime is not the approved one")
	}
	bad = r
	bad.HasComments = true
	if _, e := removal([]Record{bad}, r.Name, "A", r.Values[0], PublishTTL); e == nil {
		t.Fatal("cannot preserve comments")
	}
}
func TestHoldFailsClosed(t *testing.T) {
	now := time.Unix(1000, 0)
	p := Plan{ID: "one", Scope: scope, Claim: Assignment{Address: "192.0.2.50", Name: "printer.lab.test."}, Retirement: &Retirement{HoldSeconds: 5}}
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{{Address: p.Claim.Address, End: 1030}}}}
	for i, system := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		source := Source{system, "lab/internal", now, now.Add(time.Minute), ""}
		s.Sources = append(s.Sources, source)
		source.System = []string{"authority", "authority", "resolver", "resolver"}[i]
		s.Answers = append(s.Answers, Answer{Name: []string{p.Claim.Name, "50.2.0.192.in-addr.arpa."}[i%2], Type: []string{"A", "PTR"}[i%2], Source: source, Status: "NXDOMAIN"})
	}
	h, ready := p.UpdateHold(Hold{}, s, now)
	if ready || h.HoldUntil != 1035 {
		t.Fatal(h, ready)
	}
	s.Network.Leases = []Lease{}
	if _, ready = p.UpdateHold(h, s, time.Unix(1034, 0)); ready {
		t.Fatal("disappearing lease bypassed hold")
	}
	if _, ready = p.UpdateHold(h, s, time.Unix(1035, 0)); !ready {
		t.Fatal("valid release blocked")
	}
	s.Network.DDNS = true
	if _, ready = p.UpdateHold(h, s, time.Unix(1035, 0)); ready {
		t.Fatal("released during dynamic DNS ownership change")
	}
	s.Network.DDNS = false
	first := s.Answers[0]
	s.Answers[0] = s.Answers[2]
	if _, ready = p.UpdateHold(h, s, time.Unix(1036, 0)); ready {
		t.Error("duplicate DNS path released hold")
	}
	s.Answers[0] = first
	s.Answers[0].Name = "other.lab.test."
	if _, ready = p.UpdateHold(h, s, time.Unix(1036, 0)); ready {
		t.Error("wrong name released hold")
	}
	s.Answers[0] = first
	s.Answers[0].Source.Location = "other/view"
	if _, ready = p.UpdateHold(h, s, time.Unix(1036, 0)); ready {
		t.Error("wrong location released hold")
	}
	s.Answers[0] = first
	cached := s.Answers[2]
	s.Answers[2].Status = "NOERROR"
	s.Answers[2].Source.Observed = time.Unix(1035, 0)
	s.Answers[2].Values = []string{p.Claim.Address}
	s.Answers[2].TTL = 60
	extended, ok := p.UpdateHold(h, s, time.Unix(1036, 0))
	if ok || extended.CacheUntil != 1095 || extended.HoldUntil != 1100 || len(extended.Reasons) == 0 {
		t.Fatal("cached address did not extend hold", extended)
	}
	// Whoever waits must see which answer is meant.
	if want := "The resolver still remembers printer.lab.test. A 192.0.2.50. Wait until this ends in its cache."; !slices.Contains(extended.Reasons, want) {
		t.Errorf("no %q in %q", want, extended.Reasons)
	}
	reverse := s.Answers[3]
	s.Answers[3].Status, s.Answers[3].Values = "NOERROR", []string{p.Claim.Name}
	reason, ready := p.UpdateHold(h, s, time.Unix(1036, 0))
	if ready || !slices.Contains(reason.Reasons, "The resolver still remembers 50.2.0.192.in-addr.arpa. PTR printer.lab.test. Wait until this ends in its cache.") {
		t.Errorf("ambiguous reverse warning: %q", reason.Reasons)
	}
	s.Answers[3] = reverse
	s.Answers[0].Status, s.Answers[0].Values = "NOERROR", []string{p.Claim.Address}
	s.Answers[1].Status = "SERVFAIL"
	late, _ := p.UpdateHold(h, s, time.Unix(1036, 0))
	for _, want := range []string{"The authority still answers printer.lab.test. A with 192.0.2.50. Check who publishes it.", "The authority gave no usable answer for 50.2.0.192.in-addr.arpa. PTR. Check it, and then check again here."} {
		if !slices.Contains(late.Reasons, want) {
			t.Errorf("no %q in %q", want, late.Reasons)
		}
	}
	// Waiting for a cache does not help as long as the authority says the same.
	s.Answers[2].Status, s.Answers[2].Values = "NOERROR", []string{p.Claim.Address}
	if late, _ = p.UpdateHold(h, s, time.Unix(1036, 0)); !slices.Contains(late.Reasons, "The resolver still answers printer.lab.test. A with 192.0.2.50, because the authority does.") {
		t.Errorf("%q", late.Reasons)
	}
	s.Answers[0].Status, s.Answers[0].Values, s.Answers[1].Status = "NXDOMAIN", nil, "NXDOMAIN"
	s.Answers[2] = cached
	if _, ok := p.UpdateHold(extended, s, time.Unix(1037, 0)); ok {
		t.Fatal("lost extended cache deadline")
	}
	s.Answers[0].Source.Problem = "offline"
	if _, ready = p.UpdateHold(h, s, time.Unix(1036, 0)); ready {
		t.Fatal("observer offline")
	}
	s.Answers[0].Source.Problem = ""
	s.Network.Leases = []Lease{{Address: p.Claim.Address, End: 1050, State: 1}}
	if h, ready = p.UpdateHold(h, s, time.Unix(1036, 0)); ready || h.HoldUntil != 1055 {
		t.Fatal("late decline did not extend hold")
	}
}

// Whoever else has a value at one of our names keeps it. It must neither be
// lost nor hold our address for ever.
func TestOthersBesideARetiredDevice(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a := Assignment{Address: "192.0.2.50", Name: "printer.lab.test.", Device: "02:00:00:00:00:07"}
	reverse := "50.2.0.192.in-addr.arpa."
	src := func(system string) Source {
		return Source{System: system, Location: scope.Site + "/" + scope.View, Observed: now, Expires: now.Add(time.Minute)}
	}
	forward := Record{Zone: scope.Zone, Name: a.Name, Type: "A", TTL: PublishTTL, Values: []string{"192.0.2.89", a.Address}}
	back := Record{Zone: scope.Reverse, Name: reverse, Type: "PTR", TTL: PublishTTL, Values: []string{"old.lab.test.", a.Name}}
	f, err := removal([]Record{forward}, a.Name, "A", a.Address, PublishTTL)
	if err != nil {
		t.Fatal(err)
	}
	r, err := removal([]Record{back}, reverse, "PTR", a.Name, PublishTTL)
	if err != nil {
		t.Fatal(err)
	}
	p := Plan{ID: "printer-1", Scope: scope, Claim: a, Retirement: &Retirement{HoldSeconds: 5, ReservationDigest: "ours", SettingsDigest: "as approved", Forward: f, Reverse: r}}
	// Somebody gave the subnet another option since the approval. That must not
	// keep the address on hold for ever.
	s := Snapshot{Scope: scope, Network: DHCP{Prefix: scope.Prefix, SettingsDigest: "another option", Leases: []Lease{}, Reservations: []Assignment{a}, ReservationDigests: []string{"ours"}},
		Sources: []Source{src("PowerDNS " + scope.Zone), src("PowerDNS " + scope.Reverse), src("Kea subnet"), src("Kea leases")}, Records: []Record{back, forward}}
	is := func(want int) {
		t.Helper()
		if n, err := p.Removed(s, now); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	is(0)
	// Somebody deleted the reservation by hand. The records still have to go.
	s.Network.Reservations, s.Network.ReservationDigests = nil, nil
	is(0)
	s.Records = []Record{back, f.Updated()}
	is(1)
	s.Records = []Record{r.Updated(), f.Updated()}
	is(3)
	answer := func(forward, back []string) {
		s.Answers = nil
		for _, role := range []string{"authority", "resolver"} {
			for _, q := range []Answer{{Name: a.Name, Type: "A", Values: forward}, {Name: reverse, Type: "PTR", Values: back}} {
				q.Server, q.Source, q.Status = role, src(role), "NOERROR"
				if len(q.Values) == 0 {
					q.Status = "NXDOMAIN"
				}
				s.Answers = append(s.Answers, q)
			}
		}
	}
	past := Hold{ID: p.ID, CacheUntil: now.Unix() - 60}
	answer(f.After, r.After)
	h, free := p.UpdateHold(past, s, now)
	if !free || len(h.Notes) != 1 || !strings.Contains(h.Notes[0], "Someone else keeps a PTR record at the reverse name (old.lab.test.). No device gets 192.0.2.50 while it exists.") {
		t.Fatal(free, h)
	}
	// Our own value in a cache still counts.
	answer(f.After, back.Values)
	if h, free = p.UpdateHold(past, s, now); free || h.CacheUntil < now.Unix() {
		t.Fatal("released while a resolver still names the device", h)
	}
	// The others may clean up as well. That is worth a word and nothing more.
	s.Records = nil
	is(3)
	answer(nil, nil)
	if h, free = p.UpdateHold(past, s, now); !free || len(h.Notes) != 2 || !strings.Contains(h.Notes[0], "printer.lab.test. A also had the value 192.0.2.89 of someone else, which is gone too.") {
		t.Fatal(free, h)
	}
	s.Records = []Record{{Zone: scope.Reverse, Name: reverse, Type: "PTR", Disabled: []string{a.Name}}}
	if _, free = p.UpdateHold(past, s, now); free {
		t.Fatal("a disabled record of ours counts as removed")
	}
	s.Records = nil
	s.Network.Reservations, s.Network.ReservationDigests = []Assignment{{Address: a.Address, Device: "02:00:00:00:00:09"}}, []string{"theirs"}
	if _, err := p.Removed(s, now); err == nil {
		t.Fatal("the address was reserved for another device")
	}
}

func TestOldDeviceIsReportedWithoutBlocking(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	scope := Scope{Site: "bench", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa."}
	a := Assignment{Address: "192.0.2.50", Name: "printer-07.lab.test.", Device: "02:00:00:00:00:07"}
	src := func(system string) Source {
		return Source{System: system, Location: "bench/internal", Observed: now, Expires: now.Add(time.Minute)}
	}
	reverse := "50.2.0.192.in-addr.arpa."
	s := Snapshot{Scope: scope, Plan: []Assignment{a}, Sources: []Source{src("PowerDNS lab.test."), src("PowerDNS 2.0.192.in-addr.arpa."), src("Kea subnet"), src("Kea leases")},
		Network: DHCP{Prefix: scope.Prefix, Leases: []Lease{{Address: "192.0.2.100", Device: a.Device, End: now.Unix() + 20}}},
		// The device's new address has a name. That is no reason to hold .50.
		InUse: []Answer{{Server: "resolver 192.0.2.10:53", Name: "100.2.0.192.in-addr.arpa.", Type: "PTR", Values: []string{"pool-100.lab.test."}, Status: "NOERROR", Source: src("resolver")}}}
	for _, server := range []string{"authority", "resolver"} {
		for _, q := range [][2]string{{a.Name, "A"}, {reverse, "PTR"}} {
			s.Answers = append(s.Answers, Answer{Server: server, Name: q[0], Type: q[1], Status: "NXDOMAIN", Source: src(server)})
		}
	}
	p := Plan{ID: "printer-07-001", Scope: scope, Claim: a, Retirement: &Retirement{HoldSeconds: 5, Reverse: Removal{Before: Record{Name: reverse}}}}
	h, free := p.UpdateHold(Hold{ID: p.ID, CacheUntil: now.Unix() - 60}, s, now)
	if !free || len(h.Reasons) != 0 || len(h.Notes) != 1 || !strings.Contains(h.Notes[0], "moved to 192.0.2.100 and holds a lease there until ") {
		t.Fatal(free, h)
	}
	found := false
	for _, f := range s.Findings(now) {
		found = found || strings.Contains(f.Problem, "reverse name of 192.0.2.100, which the device uses, is pool-100.lab.test.")
	}
	if !found {
		t.Fatal("the reverse name of the address in use is missing", s.Findings(now))
	}
}
