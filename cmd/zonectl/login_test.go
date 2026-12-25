// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoginRules(t *testing.T) {
	good := Login{Name: "Example", Issuer: "https://id.example/realm", ClientID: "zonectl", Roles: map[string]string{"net-ops": "operator", "net-review": "approver", "noc": "operator"}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*Login){
		"plain http": func(l *Login) { l.Issuer = "http://id.example/" }, "no roles": func(l *Login) { l.Roles = nil }, "machine role": func(l *Login) { l.Roles = map[string]string{"x": monitorRole} },
		"long session": func(l *Login) { l.Hours = 13 }, "relative file": func(l *Login) { l.ClientSecretFile = "secret" }, "host with path": func(l *Login) { l.Hosts = []string{"id.example/x"} },
		"name": func(l *Login) { l.Name = "<b>" }, "no client": func(l *Login) { l.ClientID = "" },
	} {
		l := good
		edit(&l)
		if l.validate() == nil {
			t.Error("accepted", name)
		}
	}
	for groups, want := range map[string]string{"net-ops": "operator", "net-ops noc other": "operator", "net-ops net-review": "", "other": "", "": ""} {
		if role, ok := good.role(strings.Fields(groups)); role != want || ok != (want != "") {
			t.Error(groups, role, ok)
		}
	}
	if !same("ana#1f", "ana.renamed#1f") || same("ana#1f", "ana#2f") || same("ana", "ana#1f") || !same("ana", "ana") {
		t.Fatal("wrong identity comparison")
	}
	a, b := testSite("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7), testSite("b", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8)
	a.Login, b.Login = &good, &good
	if _, err := newEstate([]*Server{a, b}); err == nil {
		t.Fatal("one login served two tenants")
	}
	// The sign-in page names no customer to another one.
	second := good
	second.Name = "Other"
	b.Login = &second
	if e, err := newEstate([]*Server{a, b}); err != nil || !slices.Equal(e.loginNames(), []string{""}) {
		t.Fatal(err)
	}
	b = testSite("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8)
	b.Login = &second
	if e, err := newEstate([]*Server{a, b}); err != nil || !slices.Equal(e.loginNames(), []string{"Example", "Other"}) {
		t.Fatal(err)
	}
	other := good
	other.Issuer = "https://other.example/"
	b.Login = &other
	if _, err := newEstate([]*Server{a, b}); err == nil {
		t.Fatal("one name stood for two providers")
	}
}

func TestAFloodOfSignInsKeepsNobodyOut(t *testing.T) {
	now := time.Now()
	open := map[string]pendingLogin{"other": {login: "Other", until: now}}
	for i := range 3000 {
		mine := func(p pendingLogin) bool { return p.login == "Example" }
		makeRoom(open, openSignIns, mine, func(p pendingLogin) time.Time { return p.until })
		open[strconv.Itoa(i)] = pendingLogin{login: "Example", until: now.Add(time.Duration(i) * time.Millisecond)}
	}
	_, newest := open["2999"]
	_, oldest := open["1999"]
	_, other := open["other"]
	if len(open) != openSignIns+1 || !newest || oldest || !other {
		t.Fatal(len(open), newest, oldest, other)
	}
}

func TestSessionsAndHandoffsEnd(t *testing.T) {
	l := newLogins()
	now := time.Now()
	l.now = func() time.Time { return now }
	const verifier = "synthetic-verifier"
	h := handoff{person{id: "ana#1f"}, challengeOf(verifier), now.Add(handoffWait)}
	l.handoffs["CODE"] = h
	if _, ok := l.claim("CODE", "wrong"); ok {
		t.Fatal("accepted a wrong secret")
	}
	if _, ok := l.claim("CODE", verifier); ok {
		t.Fatal("a code worked after a failed attempt")
	}
	l.handoffs["CODE"] = h
	now = now.Add(handoffWait + time.Second)
	if _, ok := l.claim("CODE", verifier); ok {
		t.Fatal("an old code worked")
	}
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
