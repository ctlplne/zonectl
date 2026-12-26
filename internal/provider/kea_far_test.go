// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

// A control agent takes the same commands as the socket, over HTTPS and with a
// login, and names the service that they are for.
func TestKeaOnAnotherMachine(t *testing.T) {
	near, _ := keaStub(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"test-leases":[],"Dhcp4":{`, 1))
	reply := ""
	var last map[string]any
	agent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, password, ok := r.BasicAuth(); !ok || name != "zonectl" || password != "a:b c" {
			w.WriteHeader(401)
			io.WriteString(w, `{"result":401,"text":"Unauthorized"}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		last = nil
		json.Unmarshal(body, &last)
		if reply != "" {
			io.WriteString(w, reply)
			return
		}
		out, err := keaSite(near).keaNear(r.Context(), last)
		if err != nil {
			t.Error(err)
		}
		if out.Arguments == nil {
			out.Arguments = json.RawMessage("null")
		}
		fmt.Fprintf(w, `[{"result":%d,"text":%q,"arguments":%s}]`, *out.Result, out.Text, out.Arguments)
	}))
	t.Cleanup(agent.Close)
	dir := t.TempDir()
	file := func(name, text string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		// A restrictive umask would make the deliberately open fixture private.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := file("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: agent.Certificate().Raw})), 0o644)
	c := keaSite(agent.URL)
	c.Kea = &KeaAccess{CAFile: ca, LoginFile: file("login", "zonectl:a:b c\n", 0o600)}
	network, err := c.Network(t.Context())
	if err != nil || len(network.Reservations) != 1 || network.Reservations[0].Address != "192.0.2.45" {
		t.Fatal(network, err)
	}
	if service, _ := last["service"].([]any); len(service) != 1 || service[0] != "dhcp4" || last["command"] != "config-get" {
		t.Fatal(last)
	}
	if leases, err := c.Leases(t.Context()); err != nil || leases == nil {
		t.Fatal(leases, err)
	}
	if err := c.Reserve(t.Context(), ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer.lab.test."}, network.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if network, err = c.Network(t.Context()); err != nil || len(network.Reservations) != 2 {
		t.Fatal(network.Reservations, err)
	}
	for text, change := range map[string]func(*Config){
		"Kea refused this login":                  func(c *Config) { c.Kea.LoginFile = file("wrong", "zonectl:x", 0o600) },
		"NAME:PASSWORD":                           func(c *Config) { c.Kea.LoginFile = file("short", "zonectl", 0o600) },
		"open to other users":                     func(c *Config) { c.Kea.LoginFile = file("open", "zonectl:a:b c", 0o644) },
		"the certificate of Kea is not trusted":   func(c *Config) { c.Kea.CAFile = "" },
		"missing Kea certificate authority":       func(c *Config) { c.Kea.CAFile = "/none" },
		"Kea unavailable at https://127.0.0.1:1/": func(c *Config) { c.Socket = "https://127.0.0.1:1/" },
	} {
		bad, access := c, *c.Kea
		bad.Kea = &access
		change(&bad)
		if _, err := bad.Network(t.Context()); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%v, want %q", err, text)
		}
	}
	for _, x := range []string{"[]", "{}", "[{}]", `[{"result":0},{"result":0}]`, "no", `{"result":0,"arguments":{}}`} {
		if reply = x; true {
			if _, err := c.Network(t.Context()); err == nil || err.Error() != "incomplete Kea reply" {
				t.Errorf("%s: %v", x, err)
			}
		}
	}
	reply = `[{"result":1,"text":"unable to forward command to the dhcp4 service"}]`
	if _, err := c.Network(t.Context()); err == nil || err.Error() != "Kea refused config-get: unable to forward command to the dhcp4 service" {
		t.Error(err)
	}
}

func TestKeaAddresses(t *testing.T) {
	site := Config{Scope: keaSite("").Scope, Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53", API: "127.0.0.1:8081", KeyFile: "/run/key"}
	login := &KeaAccess{LoginFile: "/run/login"}
	for _, x := range []struct {
		socket, peer string
		access       *KeaAccess
		ok           bool
	}{
		{"/run/kea4", "", nil, true},
		{"/run/kea4", "https://kea2.example.com:8000/", login, true},
		{"https://kea1.example.com:8000/", "https://kea2.example.com:8000/", &KeaAccess{CertificateFile: "/run/crt", KeyFile: "/run/key"}, true},
		{"http://127.0.0.1:8000/", "", nil, true},
		{"/run/kea4", "https://kea2.example.com:8000/", nil, false}, // anybody could change that server
		{"/run/kea4", "HTTPS://kea2.example.com:8000/", nil, false},
		{"/run/kea4", "http://kea2.example.com:8000/", login, false},
		{"https://kea1.example.com:8000/", "https://kea1.example.com:8000/", login, false},
		{"https://zonectl:secret@kea1.example.com:8000/", "", login, false},
		{"kea1.example.com:8000", "", login, false},
		{"/run/kea4", "", &KeaAccess{LoginFile: "login"}, false},
		{"/run/kea4", "", &KeaAccess{KeyFile: "/run/key"}, false},
	} {
		site.Socket, site.PeerSocket, site.Kea = x.socket, x.peer, x.access
		if err := site.Validate(); (err == nil) != x.ok {
			t.Errorf("%s %s %+v: %v", x.socket, x.peer, x.access, err)
		}
	}
	site.Kea = &KeaAccess{LoginFile: "/run/login", CertificateFile: "/run/crt", KeyFile: "/run/tls"}
	if files := strings.Join(site.Secrets(), " "); !strings.Contains(files, "/run/login") || !strings.Contains(files, "/run/tls") {
		t.Error("a credential of Kea is not checked before the start", files)
	}
}
