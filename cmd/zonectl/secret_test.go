package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
)

func TestServerRefusesExposedFiles(t *testing.T) {
	dir := t.TempDir()
	key, hook, path := filepath.Join(dir, "key"), filepath.Join(dir, "hook"), filepath.Join(dir, "server.json")
	os.WriteFile(key, []byte("synthetic-api-key"), 0600)
	os.WriteFile(hook, []byte(strings.Repeat("s", 32)), 0600)
	scope := ddi.Scope{Tenant: "demo", Site: "bench", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	raw, _ := json.Marshal(Server{Users: []User{{"ops", "operator", digest(strings.Repeat("t", 40))}},
		Provider: provider.Config{Scope: scope, API: "127.0.0.1:8081", KeyFile: key, Socket: filepath.Join(dir, "kea"), Authority: "192.0.2.10:53", Resolver: "192.0.2.11:53"},
		Webhooks: []Webhook{{Name: "tickets-01", URL: "https://hooks.example/x", SecretFile: hook}}})
	os.WriteFile(path, raw, 0600)
	if _, err := loadServer(path); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{key, hook} {
		os.Chmod(f, 0644)
		if _, err := loadServer(path); err == nil || !strings.Contains(err.Error(), f+" is open to other users") || strings.Contains(err.Error(), "synthetic") {
			t.Fatal(f, err)
		}
		os.Chmod(f, 0600)
	}
	os.Chmod(path, 0666)
	if _, err := loadServer(path); err == nil {
		t.Fatal("accepted a configuration that anyone can change")
	}
	os.Chmod(path, 0600)
	os.Remove(key) // A missing source is reported later and does not stop the server.
	if _, err := loadServer(path); err != nil {
		t.Fatal(err)
	}
}
