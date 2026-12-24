package ddi

import (
	"encoding/json"
	"testing"
	"time"
)

func TestWindowsFromHistory(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	at := func(h int) time.Time { return now.Add(time.Duration(h) * time.Hour) }
	text := func(h int) string { return at(h).Format(time.RFC3339) }
	event := func(kind, actor string, body any) WindowEvent {
		raw, _ := json.Marshal(body)
		return WindowEvent{Kind: kind, Actor: actor, Body: raw}
	}
	f, err := NewFreeze("freeze-01", text(0), text(4), " Year end ", "ops", now)
	if err != nil || f.Reason != "Year end" {
		t.Fatal(f, err)
	}
	s, err := NewSchedule("change-01", "rev", text(1), text(2), "ops", now)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][2]string{"past": {text(-3), text(1)}, "backwards": {text(2), text(1)}, "no zone": {"2026-01-02T13:00:00", text(2)}, "empty": {text(1), text(1)}, "too long": {text(1), text(24 * 9)}, "too far": {text(24 * 100), text(24*100 + 1)}, "over": {text(0), text(0)}} {
		if _, err := NewSchedule("change-01", "rev", bad[0], bad[1], "ops", now); err == nil {
			t.Fatal("accepted", name)
		}
	}
	if _, err := NewFreeze("freeze-01", text(0), text(1), " ", "ops", now); err == nil {
		t.Fatal("accepted a freeze without a reason")
	}
	log := []WindowEvent{event("freeze", "ops", f), event("scheduled", "ops", s)}
	fs, ss, err := Windows(log)
	if err != nil || Active(fs, now) == nil || Active(fs, at(4)) != nil || Active(fs, at(-1)) != nil || len(ss) != 1 {
		t.Fatal(fs, ss, err)
	}
	if ss[0].Due(now) || !ss[0].Due(at(1)) || ss[0].Due(at(2)) || !ss[0].Expired(at(2)) || ss[0].Expired(at(1)) {
		t.Fatal("wrong window edges")
	}
	run := event("schedule-run", "ops", map[string]string{"ID": "change-01", "Revision": "rev"})
	fail := event("schedule-result", "ops", map[string]string{"ID": "change-01", "Revision": "rev", "Reason": "provider offline"})
	_, ss, err = Windows(append(log, run, fail, run))
	if err != nil || ss[0].Attempts != 2 || ss[0].State != "running" || ss[0].Last != "provider offline" {
		t.Fatal(ss, err)
	}
	first := run
	first.Occurred = at(1)
	_, ss, _ = Windows(append(log, first, fail))
	if ss[0].Due(at(1).Add(9*time.Second)) || !ss[0].Due(at(1).Add(10*time.Second)) {
		t.Fatal("first retry")
	}
	first.Occurred = at(1).Add(10 * time.Second)
	_, ss, _ = Windows(append(log, run, fail, first, fail))
	if ss[0].Due(at(1).Add(29*time.Second)) || !ss[0].Due(at(1).Add(30*time.Second)) {
		t.Fatal("second retry")
	}
	for _, state := range []string{"finished", "stopped", "missed"} {
		_, ss, err = Windows(append(log, run, event("schedule-result", "ops", map[string]string{"ID": "change-01", "Revision": "rev", "Result": state})))
		if err != nil || ss[0].State != state || ss[0].Due(at(1)) || ss[0].Expired(at(9)) {
			t.Fatal(state, ss, err)
		}
	}
	lifted := append(log, event("unfreeze", "reviewer", map[string]string{"ID": "freeze-01", "Reason": "Outage repair"}))
	fs, _, err = Windows(lifted)
	if err != nil || Active(fs, now) != nil || fs[0].LiftedBy != "reviewer" || fs[0].LiftedCause != "Outage repair" {
		t.Fatal(fs, err)
	}
	next := s
	next.Revision = "rev2"
	_, ss, err = Windows(append(log, event("unscheduled", "ops", map[string]string{"ID": "change-01", "Revision": "rev", "Reason": "moved"}), event("scheduled", "ops", next)))
	if err != nil || len(ss) != 1 || ss[0].Revision != "rev2" || ss[0].State != "waiting" || ss[0].Attempts != 0 {
		t.Fatal(ss, err)
	}
	for name, bad := range map[string]WindowEvent{
		"unknown kind":   event("other", "x", s),
		"other revision": event("schedule-run", "x", map[string]string{"ID": "change-01", "Revision": "old"}),
		"unknown freeze": event("unfreeze", "x", map[string]string{"ID": "freeze-99"}),
		"repeated":       event("freeze", "x", f),
		"unreadable":     {Kind: "freeze", Body: []byte("[]")},
	} {
		if _, _, err := Windows(append(log, bad)); err == nil {
			t.Fatal("accepted", name)
		}
	}
}
