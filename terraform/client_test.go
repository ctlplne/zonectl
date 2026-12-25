// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "synthetic-requester-token-0000000000000000"

func tokenFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(token+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClientStaysOnLoopback(t *testing.T) {
	file := tokenFile(t)
	os.Chmod(file, 0644)
	if _, err := newClient("http://127.0.0.1:8771", file, ""); err == nil || !strings.Contains(err.Error(), "open to other users") {
		t.Fatal("accepted an exposed token", err)
	}
	os.Chmod(file, 0600)
	for _, bad := range []string{"https://127.0.0.1:8771", "http://zonectl.example:8771", "http://localhost:8771", "http://192.0.2.1:8771", "http://u:p@127.0.0.1:8771", "http://127.0.0.1:8771/v1", ""} {
		if _, err := newClient(bad, file, ""); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, err := newClient("http://127.0.0.1:8771", "/nonexistent", ""); err == nil {
		t.Fatal("accepted a missing token")
	}
}

func TestClientCalls(t *testing.T) {
	stolen := false
	thief := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen = true }))
	defer thief.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Zonectl-Site") != "0123456789ab" {
			t.Error("wrong headers")
		}
		switch r.URL.Path {
		case "/v1/changes":
			w.Write([]byte(`[{"Revision":"r","State":"verified","Plan":{"ID":"printer-01","RetireOn":"2030-01-01","Claim":{"Address":"192.0.2.50","Name":"printer.lab.test.","Device":"02:00:00:00:00:07","Owner":"o"}}}]`))
		case "/v1/request":
			var in struct {
				ID      string
				Request request
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || r.Method != "POST" || in.ID != "printer-02" || in.Request.RetireOn != "2030-01-01" {
				t.Error("wrong request", in)
			}
			w.WriteHeader(409)
			w.Write([]byte(`"device identifier or name already in use"`))
		case "/v1/device":
			http.Redirect(w, r, thief.URL, 302)
		}
	}))
	defer srv.Close()
	c, err := newClient(srv.URL, tokenFile(t), "0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	x, ok, err := c.find(ctx, "printer-01")
	if err != nil || !ok || x.Plan.Claim.Address != "192.0.2.50" {
		t.Fatal(x, ok, err)
	}
	var m deviceModel
	if m.set(x); m.Name.ValueString() != "printer.lab.test" || m.State.ValueString() != "verified" {
		t.Fatal(m)
	}
	if _, ok, err := c.find(ctx, "printer-99"); ok || err != nil {
		t.Fatal("found a missing change", err)
	}
	var problem apiError
	if _, err := c.request(ctx, "printer-02", request{RetireOn: "2030-01-01"}); !errors.As(err, &problem) || problem.Status != 409 || !strings.Contains(problem.Message, "already in use") {
		t.Fatal(err)
	}
	if _, err := c.device(ctx, "printer-01"); err == nil || stolen {
		t.Fatal("followed a redirect with the token", err)
	}
}
