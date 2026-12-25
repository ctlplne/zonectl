// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

const sharedKea = `{"Dhcp4":{"dhcp-ddns":{"enable-updates":false},"valid-lifetime":4000,
 "option-data":[{"name":"domain-name-servers","data":"192.0.2.10"},{"name":"domain-name","data":"corp.test"}],
 "subnet4":[
  {"id":7,"subnet":"192.0.2.0/24","pools":[{"pool":"192.0.2.100-192.0.2.149"}],"option-data":[{"name":"domain-name","data":"lab.test"}],"reservations":[{"hw-address":"02:00:00:00:00:45","ip-address":"192.0.2.45","hostname":"plotter"}]},
  {"id":8,"subnet":"198.18.32.0/22","pools":[{"pool":"198.18.34.0-198.18.35.200"}],"reservations":[{"hw-address":"02:00:00:00:08:01","ip-address":"198.18.32.9","hostname":"other"}],"user-context":{"keep":"me"}}],
 "shared-networks":[{"name":"floor","subnet4":[{"id":9,"subnet":"198.18.64.0/26"}]}]}}`

// keaStub answers one command per connection and stores accepted configuration.
func keaStub(t *testing.T, config string) (string, func() map[string]any) {
	t.Helper()
	dir, err := os.MkdirTemp("", "zk") // Unix socket paths have a short limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "k")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var live map[string]any
	if json.Unmarshal([]byte(config), &live) != nil {
		t.Fatal("bad fixture")
	}
	// Prepared before the first question, because zonectl gives up on a server
	// that is silent for four seconds and this machine can be busy.
	leases, _ := json.Marshal(live["test-leases"])
	state := make(chan map[string]any, 1)
	state <- live
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var in struct {
				Command   string
				Arguments map[string]any
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			json.Unmarshal(line, &in)
			now := <-state
			if in.Command == "config-set" {
				now = in.Arguments
			}
			out := map[string]any{"result": 0}
			if in.Command == "config-get" {
				out["arguments"] = now
			}
			if in.Command == "lease4-get-all" {
				out["arguments"] = map[string]any{"leases": json.RawMessage(leases)}
			}
			json.NewEncoder(c).Encode(out)
			state <- now
			c.Close()
		}
	}()
	return path, func() map[string]any { now := <-state; state <- now; return now }
}

func TestOneSpellingForADevice(t *testing.T) {
	for text, want := range map[string]string{
		"02:00:00:00:00:07": "02:00:00:00:00:07", "2:0:0:0:0:7": "02:00:00:00:00:07", "02-00-00-00-0A-07": "02:00:00:00:0a:07", "0200000000AB": "02:00:00:00:00:ab",
		"0x000100012a": "00:01:00:01:2a", "0:1:0:1:2a": "00:01:00:01:2a", "": "", "'printer'": "'printer'", "abc": "abc", "02:00:zz": "02:00:zz", "02:000:01": "02:000:01",
	} {
		if got := plainIdentifier(text); got != want {
			t.Error(text, got)
		}
	}
	socket, _ := keaStub(t, strings.Replace(sharedKea, "02:00:00:00:00:45", "2:0:0:0:0:45", 1))
	d, err := keaSite(socket).Network(context.Background())
	if err != nil || d.Reservations[0].Device != "02:00:00:00:00:45" {
		t.Fatal(d.Reservations, err)
	}
}

func keaSite(socket string) Config {
	return Config{Socket: socket, Scope: ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}}
}

// Most servers set the lease times once for all subnets. Kea also holds much
// that zonectl does not show, and an export has to say so.
func TestTimersAndSettingsThatAreNotShown(t *testing.T) {
	socket, _ := keaStub(t, `{"Dhcp4":{"dhcp-ddns":{"enable-updates":false},"valid-lifetime":7200,"renew-timer":900,"rebind-timer":1800,
 "option-data":[{"name":"routers","data":"192.0.2.1"},{"name":"boot-file-name","data":"x","space":"dhcp4","code":67,"csv-format":true},{"code":224,"data":"01ff","csv-format":false,"name":""}],
 "shared-networks":[{"name":"floor","renew-timer":600,"subnet4":[{"id":7,"subnet":"192.0.2.0/24","rebind-timer":1500,"next-server":"192.0.2.9","boot-file-name":"","interface":"",
  "pools":[{"pool":"192.0.2.100-192.0.2.149","option-data":[]},{"pool":"192.0.2.160-192.0.2.169","client-class":"phones"}],
  "option-data":[{"name":"domain-name","data":"0a0b","csv-format":false},{"name":"routers","data":"192.0.2.2","space":"vendor-4491"},{"name":"ntp-servers","data":"192.0.2.3","client-classes":["lab"]}],
  "reservations":[{"hw-address":"02:00:00:00:00:45","ip-address":"192.0.2.45","hostname":"plotter","option-data":[],"client-classes":[],"next-server":"0.0.0.0","server-hostname":"","boot-file-name":""},
   {"hw-address":"02:00:00:00:00:46","ip-address":"192.0.2.46","option-data":[{"name":"routers","data":"192.0.2.3"}],"user-context":{"desk":7}},{"client-id":"01:02:03","ip-address":"192.0.2.47"}]}]}]}}`)
	d, err := keaSite(socket).Network(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.Lifetime != 7200 || d.Renew != 600 || d.Rebind != 1500 {
		t.Error("the most specific level decides about each timer", d.Lifetime, d.Renew, d.Rebind)
	}
	if len(d.Options) != 1 || d.Options["routers"] != "192.0.2.1" {
		t.Error("an option of another space, for one class or without a text is shown", d.Options)
	}
	want := []string{"subnet setting next-server", "pool 192.0.2.160-192.0.2.169: client-class", "reservation 192.0.2.46: option-data, user-context", "reservation 192.0.2.47: client-id",
		"option boot-file-name", "option number 224", "option domain-name", "option routers of vendor-4491", "option ntp-servers for class lab"}
	if !slices.Equal(d.Unread, want) {
		t.Errorf("%q", d.Unread)
	}
}

func TestHiddenPasswordStopsWrites(t *testing.T) {
	hidden := strings.Replace(sharedKea, `{"Dhcp4":{`, `{"Dhcp4":{"lease-database":{"type":"postgresql","password":"*****"},`, 1)
	socket, live := keaStub(t, hidden)
	before := ddi.Fingerprint(live())
	c := keaSite(socket)
	n, err := c.Network(context.Background())
	if err != nil || len(n.Restricts) != 1 || !strings.Contains(n.Restricts[0], "hides a password") {
		t.Fatal(n.Restricts, err)
	}
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer-07.lab.test."}
	if err := c.Reserve(context.Background(), a, n.ConfigDigest); !errors.Is(err, errMasked) || ddi.Fingerprint(live()) != before {
		t.Fatal("wrote a hidden password back", err)
	}
	if masked(map[string]any{"password": "real*****", "test": "**", "list": []any{"a"}}) {
		t.Fatal("ordinary values look hidden")
	}
}

func TestOneSubnetOnASharedKeaServer(t *testing.T) {
	socket, live := keaStub(t, sharedKea)
	c := keaSite(socket)
	ctx := context.Background()
	before, err := c.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.Prefix != "192.0.2.0/24" || len(before.Reservations) != 1 || len(before.Pools) != 1 || before.Options["domain-name"] != "lab.test" || before.Options["domain-name-servers"] != "192.0.2.10" || before.Lifetime != 4000 || len(before.Unread) != 0 {
		t.Fatal("wrong subnet or inheritance", before)
	}
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer-07.lab.test."}
	if err := c.Reserve(ctx, a, before.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	json.Unmarshal([]byte(sharedKea), &want)
	got := live()["Dhcp4"].(map[string]any)
	for _, k := range []string{"shared-networks", "option-data", "valid-lifetime", "dhcp-ddns"} {
		if ddi.Fingerprint(got[k]) != ddi.Fingerprint(want["Dhcp4"].(map[string]any)[k]) {
			t.Fatal("changed", k)
		}
	}
	if ddi.Fingerprint(got["subnet4"].([]any)[1]) != ddi.Fingerprint(want["Dhcp4"].(map[string]any)["subnet4"].([]any)[1]) {
		t.Fatal("changed the other subnet")
	}
	if len(got["subnet4"].([]any)[0].(map[string]any)["reservations"].([]any)) != 2 {
		t.Fatal("reservation missing")
	}
	if err := c.Reserve(ctx, a, before.ConfigDigest); err == nil {
		t.Fatal("wrote over a newer configuration")
	}
	after, err := c.Network(ctx)
	if err != nil || after.SettingsDigest != before.SettingsDigest || after.ConfigDigest == before.ConfigDigest {
		t.Fatal("own reservation changed the policy digest", err)
	}
	for name, x := range map[string]struct {
		old, new string
		same     bool
	}{
		"other subnet's pool":        {"198.18.34.0-", "198.18.33.0-", true},
		"other subnet's reservation": {"02:00:00:00:08:01", "02:00:00:00:08:02", true},
		"own pool":                   {"192.0.2.149", "192.0.2.150", false},
		"inherited option":           {"corp.test", "corp2.test", false},
		"renumbered neighbour":       {"198.18.32.0/22", "198.18.36.0/22", false},
	} {
		s, _ := keaStub(t, strings.Replace(sharedKea, x.old, x.new, 1))
		n, err := keaSite(s).Network(ctx)
		if err != nil || (n.SettingsDigest == before.SettingsDigest) != x.same {
			t.Fatal(name, err)
		}
	}
	for name, x := range map[string][2]string{
		"missing subnet":           {`"id":7`, `"id":70`},
		"moved subnet":             {"192.0.2.0/24", "192.0.3.0/24"},
		"repeated ID":              {`"id":8`, `"id":7`},
		"overlap":                  {"198.18.32.0/22", "192.0.0.0/22"},
		"overlap in a network":     {"198.18.64.0/26", "192.0.2.64/26"},
		"twice, once in a network": {`"id":9,"subnet":"198.18.64.0/26"`, `"id":7,"subnet":"192.0.2.0/24"`},
		"global reservation":       {`"valid-lifetime":4000`, `"reservations":[{"hw-address":"02:00:00:00:00:01"}]`},
	} {
		s, _ := keaStub(t, strings.Replace(sharedKea, x[0], x[1], 1))
		if _, err := keaSite(s).Network(ctx); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

const floorKea = `{"Dhcp4":{"dhcp-ddns":{"enable-updates":false},"valid-lifetime":4000,
 "option-data":[{"name":"domain-name-servers","data":"192.0.2.10"},{"name":"domain-name","data":"corp.test"},{"name":"ntp-servers","data":"192.0.2.1"}],
 "subnet4":[{"id":8,"subnet":"198.18.32.0/22"}],
 "shared-networks":[{"name":"floor","relay":{"ip-addresses":["192.0.2.1"]},"option-data":[{"name":"domain-name","data":"floor.test"},{"name":"routers","data":"192.0.2.1"}],"subnet4":[
  {"id":9,"subnet":"198.18.64.0/26","user-context":{"keep":"me"},"reservations":[{"hw-address":"02:00:00:00:00:AA","ip-address":"198.18.64.5","hostname":"badge"}]},
  {"id":7,"subnet":"192.0.2.0/24","pools":[{"pool":"192.0.2.100-192.0.2.149"}],"option-data":[{"name":"domain-name","data":"lab.test"}]}]},
  {"name":"other","option-data":[{"name":"routers","data":"198.18.96.1"}],"subnet4":[{"id":10,"subnet":"198.18.96.0/26"}]}]}}`

func TestSubnetInASharedNetwork(t *testing.T) {
	ctx := context.Background()
	socket, live := keaStub(t, floorKea)
	c := keaSite(socket)
	n, err := c.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"domain-name": "lab.test", "domain-name-servers": "192.0.2.10", "ntp-servers": "192.0.2.1", "routers": "192.0.2.1"}
	if n.Shared != "floor" || ddi.Fingerprint(n.Options) != ddi.Fingerprint(want) || len(n.Relays) != 1 || n.Relays[0] != "192.0.2.1" || len(n.Nearby) != 1 || n.Nearby[0].Device != "02:00:00:00:00:aa" {
		t.Fatalf("%+v", n)
	}
	a := ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "printer-07.lab.test."}
	if err := c.Reserve(ctx, a, n.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	var before map[string]any
	json.Unmarshal([]byte(floorKea), &before)
	nets := func(m map[string]any) []any { return m["Dhcp4"].(map[string]any)["shared-networks"].([]any) }
	got, was := nets(live()), nets(before)
	mine := got[0].(map[string]any)["subnet4"].([]any)
	if len(mine[1].(map[string]any)["reservations"].([]any)) != 1 || ddi.Fingerprint(mine[0]) != ddi.Fingerprint(was[0].(map[string]any)["subnet4"].([]any)[0]) || ddi.Fingerprint(got[1]) != ddi.Fingerprint(was[1]) {
		t.Fatal("wrote outside its own subnet", got)
	}
	after, err := c.Network(ctx)
	if err != nil || after.SettingsDigest != n.SettingsDigest {
		t.Fatal("own reservation changed the policy digest", err)
	}
	for name, x := range map[string]struct {
		old, new string
		same     bool
	}{
		"option of our network":         {"floor.test", "floor2.test", false},
		"relay of our network":          {`"ip-addresses":["192.0.2.1"]`, `"ip-addresses":["192.0.2.2"]`, false},
		"reservation beside us":         {"198.18.64.5", "198.18.64.6", true},
		"option of another network":     {"198.18.96.1", "198.18.96.2", true},
		"another subnet in our network": {"198.18.64.0/26", "198.18.64.0/27", false},
	} {
		s, _ := keaStub(t, strings.Replace(floorKea, x.old, x.new, 1))
		m, err := keaSite(s).Network(ctx)
		if err != nil || (m.SettingsDigest == n.SettingsDigest) != x.same {
			t.Error(name, err)
		}
	}
	s, _ := keaStub(t, strings.Replace(floorKea, `"pools":[{"pool":"192.0.2.100-192.0.2.149"}],`, `"relay":{"ip-addresses":["192.0.2.3"]},`, 1))
	if m, err := keaSite(s).Network(ctx); err != nil || len(m.Relays) != 1 || m.Relays[0] != "192.0.2.3" {
		t.Fatal("the subnet's own relay must win", m.Relays, err)
	}
}
