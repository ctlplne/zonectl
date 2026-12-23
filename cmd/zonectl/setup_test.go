package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitializeOnceWithPrivateIdentities(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "site")
	profile := filepath.Join(base, "profile.json")
	body := `{"Scope":{"Tenant":"team","Site":"bench","Domain":"default","View":"internal","Prefix":"192.0.2.0/24","Zone":"lab.test.","Reverse":"2.0.192.in-addr.arpa.","SubnetID":7},"API":"127.0.0.1:8081","KeyFile":"/no/key","Socket":"/no/socket","Authority":"127.0.0.1:5300","Resolver":"127.0.0.1:5301"}`
	args := []string{"init", profile, dir}
	if err := os.WriteFile(profile, []byte(body+"{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if setup(args) == nil {
		t.Fatal("ignored trailing profile")
	}
	if err := os.WriteFile(profile, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if e := setup(args); e != nil {
		t.Fatal(e)
	}
	if setup(args) == nil {
		t.Fatal("overwrote existing site")
	}
	read := func(name string) []byte {
		path := filepath.Join(dir, name)
		stat, e := os.Stat(path)
		if e != nil || stat.Mode().Perm()&0077 != 0 {
			t.Fatalf("file is not private: %s", name)
		}
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	raw := read("server.json")
	var server Server
	if err := json.Unmarshal(raw, &server); err != nil {
		t.Fatal(err)
	}
	if len(server.Users) != 4 || server.Execution.Exclusive || server.Delegated.First != "" || server.Delegated.Last != "" {
		t.Fatal("default privileges")
	}
	for _, role := range []string{"operator", "requester", "approver", "observer"} {
		tok := strings.TrimSpace(string(read(role + ".token")))
		if len(tok) < 32 || bytes.Contains(raw, []byte(tok)) {
			t.Fatal("raw credential in configuration")
		}
		r := httptest.NewRequest("GET", "/v1/identity", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		u, ok := server.user(r)
		if !ok || u.Role != role {
			t.Fatal("role mismatch")
		}
	}
}
