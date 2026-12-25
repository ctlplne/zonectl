// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestChallengeGrant(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	g := ChallengeGrant{User: "trstctl", Names: []string{"web.lab.test."}, Until: now.Add(time.Hour)}
	if err := g.Validate(scope); err != nil {
		t.Fatal(err)
	}
	if name, err := g.Allows("trstctl", "Web.lab.test", now); err != nil || name != "_acme-challenge.web.lab.test." {
		t.Fatal(name, err)
	}
	for _, x := range [][2]string{{"other", "web.lab.test"}, {"trstctl", "db.lab.test"}, {"trstctl", "a.web.lab.test"}, {"trstctl", "lab.test"}, {"trstctl", "web.lab.test/../x"}} {
		if _, err := g.Allows(x[0], x[1], now); err == nil {
			t.Fatal("allowed", x)
		}
	}
	if _, err := g.Allows("trstctl", "web.lab.test", g.Until); err == nil {
		t.Fatal("allowed after the end")
	}
	for name, edit := range map[string]func(*ChallengeGrant){
		"wildcard": func(g *ChallengeGrant) { g.Names = []string{"*.lab.test."} }, "foreign": func(g *ChallengeGrant) { g.Names = []string{"web.example."} },
		"no end": func(g *ChallengeGrant) { g.Until = time.Time{} }, "no names": func(g *ChallengeGrant) { g.Names = nil }, "no user": func(g *ChallengeGrant) { g.User = "" }} {
		x := g
		edit(&x)
		if x.Validate(scope) == nil {
			t.Fatal("accepted", name)
		}
	}
	if !ValidChallenge(strings.Repeat("a", 43)) || ValidChallenge(strings.Repeat("a", 42)) || ValidChallenge(strings.Repeat("a", 42)+`"`) {
		t.Fatal("value format")
	}
}

func TestEditTXTKeepsOtherValues(t *testing.T) {
	name := "_acme-challenge.web.lab.test."
	r := Record{Zone: scope.Zone, Name: name, Type: "TXT", TTL: 300, Values: []string{`"first"`, `"foreign"`}}
	before, after, done, err := EditTXT([]Record{r}, scope.Zone, name, "second", true)
	if err != nil || done || after.TTL != 300 || !slices.Equal(after.Values, []string{`"first"`, `"foreign"`, `"second"`}) || len(before.Values) != 2 {
		t.Fatal(before, after, done, err)
	}
	_, after, done, err = EditTXT([]Record{after}, scope.Zone, name, "first", false)
	if err != nil || done || !slices.Equal(after.Values, []string{`"foreign"`, `"second"`}) {
		t.Fatal(after, done, err)
	}
	if _, _, done, _ = EditTXT([]Record{r}, scope.Zone, name, "first", true); !done {
		t.Fatal("a repeated add is not finished")
	}
	if _, _, done, _ = EditTXT(nil, scope.Zone, name, "first", false); !done {
		t.Fatal("a repeated removal is not finished")
	}
	if _, after, _, _ = EditTXT(nil, scope.Zone, name, "only", true); after.TTL != ChallengeTTL {
		t.Fatal(after)
	}
	for what, records := range map[string][]Record{
		"CNAME":     {{Zone: scope.Zone, Name: name, Type: "CNAME", Values: []string{"x."}}},
		"delegated": {{Zone: scope.Zone, Name: "web.lab.test.", Type: "NS", Values: []string{"ns."}}},
		"settings":  {{Zone: scope.Zone, Name: name, Type: "TXT", HasComments: true}},
	} {
		if _, _, _, err := EditTXT(records, scope.Zone, name, "v", true); err == nil {
			t.Fatal("changed", what)
		}
	}
}

func TestChallengesFromHistory(t *testing.T) {
	event := func(kind, id string) WindowEvent {
		raw, _ := json.Marshal(map[string]string{"ID": id, "Name": "n", "Value": "v"})
		return WindowEvent{Kind: kind, Actor: "trstctl", Body: raw}
	}
	log := []WindowEvent{event("challenge", "one"), event("challenge-published", "one"), event("challenge", "two"), event("challenge-removing", "one")}
	got, err := Challenges(log)
	if err != nil || len(got) != 2 {
		t.Fatal(got, err)
	}
	for _, c := range got {
		if want := map[string]string{"one": "removing", "two": "pending"}[c.ID]; c.State != want || c.By != "trstctl" || c.Value != "v" {
			t.Fatal(c)
		}
	}
	for _, bad := range []WindowEvent{event("challenge", "one"), event("challenge-removed", "three"), event("other", "one")} {
		if _, err := Challenges(append(log, bad)); err == nil {
			t.Fatal("accepted", bad.Kind)
		}
	}
}
