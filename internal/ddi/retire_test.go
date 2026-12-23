package ddi

import (
	"testing"
	"time"
)

func TestWithdrawalRequiresExactSet(t *testing.T) {
	r := Record{Zone: scope.Zone, Name: "printer.lab.test.", Type: "A", Values: []string{"192.0.2.50", "192.0.2.89"}, TTL: PublishTTL}
	m, e := removal([]Record{r}, r.Name, "A", r.Values[0])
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
	if _, e := m.Match(nil); e == nil {
		t.Fatal("lost sibling value")
	}
	bad = r
	bad.HasComments = true
	if _, e := removal([]Record{bad}, r.Name, "A", r.Values[0]); e == nil {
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
