// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zonectl/internal/standin"
)

// The real OpenTofu binary and provider against the real API and database. Only
// the management API listens, on its usual loopback port.
func TestOpenTofuLifecycle(t *testing.T) {
	b := newBench(t)
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", endpoint)
	if err != nil {
		t.Fatal("port 8771 on loopback must be free", err)
	}
	api := &http.Server{Handler: e}
	go api.Serve(l)
	t.Cleanup(func() { api.Close() })
	root, _ := filepath.Abs("../..")
	work, bin := t.TempDir(), t.TempDir()
	build := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(bin, "terraform-provider-zonectl"), ".")
	build.Dir = filepath.Join(root, "terraform")
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(work, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("token", b.tokens["developer"])
	write("tofurc", `provider_installation {
  dev_overrides { "ctlplne/zonectl" = "`+bin+`" }
  direct {}
}`)
	tofu := func(want int, args ...string) string {
		t.Helper()
		if args[0] != "state" { // flags go before the arguments
			args = append([]string{args[0], "-no-color", "-input=false"}, args[1:]...)
		}
		cmd := exec.Command("tofu", args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+filepath.Join(work, "tofurc"), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		code := 0
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != want {
			t.Fatalf("tofu %v: exit %d, want %d\n%s", args, code, want, out.String())
		}
		return strings.Join(strings.Fields(strings.NewReplacer("│", "").Replace(out.String())), " ")
	}
	device := func(n, wait, limit string) string {
		return `
resource "zonectl_device" "p` + n + `" {
  id        = "printer-` + n + `-001"
  name      = "printer-` + n + `.lab.test"
  device    = "02:00:00:00:00:` + n + `"
  owner     = "Facilities"
  reason    = "Replace lobby printer"
  retire_on = "2099-01-01"
  wait_for  = "` + wait + `"
  timeout   = "` + limit + `"
}
`
	}
	config := func(devices ...string) {
		write("main.tf", `terraform {
  required_providers {
    zonectl = { source = "ctlplne/zonectl" }
  }
}
provider "zonectl" { token_file = "token" }
`+strings.Join(devices, ""))
	}
	attrs := func() obj {
		t.Helper()
		cmd := exec.Command("tofu", "show", "-json")
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "TF_CLI_CONFIG_FILE="+filepath.Join(work, "tofurc"))
		raw, err := cmd.Output()
		var s struct {
			Values struct {
				Root struct{ Resources []struct{ Values obj } } `json:"root_module"`
			}
		}
		if err != nil || json.Unmarshal(raw, &s) != nil || len(s.Values.Root.Resources) != 1 {
			t.Fatal(err, string(raw))
		}
		return s.Values.Root.Resources[0].Values
	}
	config(device("07", "proposed", "1m"))
	tofu(0, "apply", "-auto-approve")
	if v := attrs(); v["address"] != "192.0.2.50" || v["state"] != "proposed" || b.cloud.Writes != 0 || b.keaSets != 0 {
		t.Fatal("requested device", v, b.cloud.Writes)
	}
	raw, _ := os.ReadFile(filepath.Join(work, "terraform.tfstate"))
	if strings.Contains(string(raw), b.tokens["developer"]) {
		t.Fatal("token in the state")
	}
	tofu(0, "plan", "-detailed-exitcode")
	t.Log("PASS request, stable plan and no token in the state")

	find := func(id string) (rev string) {
		var list []struct {
			Revision string
			Plan     struct{ ID string }
		}
		b.do("netops", "changes", nil, 200, &list)
		for _, w := range list {
			if w.Plan.ID == id {
				rev = w.Revision
			}
		}
		return rev
	}
	id := "printer-07-001"
	b.do("reviewer", "approve", obj{"ID": id, "Revision": find(id)}, 200, nil)
	b.do("netops", "apply", obj{"ID": id, "Revision": find(id)}, 200, nil)
	now := time.Now().Unix()
	b.mu.Lock()
	b.leases = []any{obj{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": now - 60, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	b.do("client", "observe", obj{"ID": id, "Revision": find(id), "Device": "02:00:00:00:00:07", "Address": "192.0.2.50", "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": "192.0.2.50", "Reverse": "printer-07.lab.test.", "Location": "bench/internal", "Bound": now - 900, "Renewed": now - 60, "Queried": now, "Lifetime": 28800}, 200, nil)
	tofu(0, "apply", "-refresh-only", "-auto-approve")
	if v := attrs(); v["state"] != "verified" || len(v["drift"].([]any)) != 0 {
		t.Fatal(v)
	}
	tofu(0, "plan", "-detailed-exitcode")
	t.Log("PASS a refresh picked up the approved and verified change")

	set := func(v string) {
		b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, []standin.Set{{Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{v}}})
	}
	set("192.0.2.77")
	if out := tofu(2, "plan", "-refresh-only", "-detailed-exitcode"); !strings.Contains(out, "was changed outside zonectl") || !strings.Contains(out, "A is 192.0.2.77, expected 192.0.2.50") {
		t.Fatal(out)
	}
	set("192.0.2.50")
	b.dnsDown.Store(true)
	if out := tofu(0, "plan", "-detailed-exitcode"); !strings.Contains(out, "drift is unknown") {
		t.Fatal(out)
	}
	b.dnsDown.Store(false)
	t.Log("PASS drift was reported on the next refresh. A silent source was reported as unknown")

	config(device("07", "proposed", "1m"), device("08", "published", "5s"))
	if out := tofu(1, "apply", "-auto-approve"); !strings.Contains(out, "Still waiting") || b.state("printer-08-001") != "proposed" {
		t.Fatal(out)
	}
	config(device("07", "proposed", "1m"))
	tofu(0, "apply", "-auto-approve")
	if b.state("printer-08-001") != "cancelled" {
		t.Fatal(b.state("printer-08-001"))
	}
	tofu(0, "state", "rm", "zonectl_device.p07")
	tofu(0, "import", "zonectl_device.p07", id)
	// The wait settings are not part of the device, so import uses the defaults.
	if out := tofu(2, "plan", "-detailed-exitcode"); !strings.Contains(out, "0 to add, 1 to change, 0 to destroy") {
		t.Fatal(out)
	}
	writes := b.cloud.Writes
	tofu(0, "apply", "-auto-approve")
	if b.cloud.Writes != writes || b.keaSets != 1 || b.state(id) != "verified" {
		t.Fatal("a wait setting changed the device")
	}
	tofu(0, "plan", "-detailed-exitcode")
	t.Log("PASS a timeout kept the claim, removal cancelled it, and import left the device alone")

	if out := tofu(0, "destroy", "-auto-approve"); !strings.Contains(out, "still published until") || b.state(id) != "retire-proposed" || b.values("printer-07.lab.test.") != "192.0.2.50" {
		t.Fatal(out, b.state(id))
	}
	t.Log("PASS destroy only requested retirement")
}
