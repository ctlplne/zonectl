package provider

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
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
	path := filepath.Join(t.TempDir(), "k.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var live map[string]any
	if json.Unmarshal([]byte(config), &live) != nil {
		t.Fatal("bad fixture")
	}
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
			json.NewEncoder(c).Encode(out)
			state <- now
			c.Close()
		}
	}()
	return path, func() map[string]any { now := <-state; state <- now; return now }
}

func keaSite(socket string) Config {
	return Config{Socket: socket, Scope: ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}}
}

func TestOneSubnetOnASharedKeaServer(t *testing.T) {
	socket, live := keaStub(t, sharedKea)
	c := keaSite(socket)
	ctx := context.Background()
	before, err := c.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.Prefix != "192.0.2.0/24" || len(before.Reservations) != 1 || len(before.Pools) != 1 || before.Options["domain-name"] != "lab.test" || before.Options["domain-name-servers"] != "192.0.2.10" {
		t.Fatal("wrong subnet or option inheritance", before)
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
		"missing subnet":        {`"id":7`, `"id":70`},
		"moved subnet":          {"192.0.2.0/24", "192.0.3.0/24"},
		"repeated ID":           {`"id":8`, `"id":7`},
		"overlap":               {"198.18.32.0/22", "192.0.0.0/22"},
		"overlap in a network":  {"198.18.64.0/26", "192.0.2.64/26"},
		"inside shared network": {`"id":9,"subnet":"198.18.64.0/26"`, `"id":7,"subnet":"192.0.2.0/24"`},
		"global reservation":    {`"valid-lifetime":4000`, `"reservations":[{"hw-address":"02:00:00:00:00:01"}]`},
	} {
		s, _ := keaStub(t, strings.Replace(sharedKea, x[0], x[1], 1))
		if _, err := keaSite(s).Network(ctx); err == nil {
			t.Fatal("accepted", name)
		}
	}
}
