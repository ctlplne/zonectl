// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

const kea6 = `{"Dhcp6":{"dhcp-ddns":{"enable-updates":false},"valid-lifetime":4000,
 "option-data":[{"name":"dns-servers","data":"2001:db8:7::10"}],
 "subnet6":[
  {"id":17,"subnet":"2001:db8:7::/64","valid-lifetime":60,"renew-timer":10,"rebind-timer":30,"pools":[{"pool":"2001:db8:7::100/120"}],
   "pd-pools":[{"prefix":"2001:db8:7:0:8000::","prefix-len":80,"delegated-len":96},{"prefix":"2001:db8:7100::","prefix-len":48,"delegated-len":64}],
   "option-data":[{"name":"domain-search","data":"lab.test"}],
   "reservations":[
    {"duid":"00:03:00:01:02:00:00:00:00:45","ip-addresses":["2001:DB8:7:0::45"],"hostname":"plotter"},
    {"duid":"00:03:00:01:02:00:00:00:00:46","ip-addresses":["2001:db8:7::46","2001:db8:7::47"],"prefixes":["2001:db8:7100::/64"],"hostname":"router"},
    {"hw-address":"02:00:00:00:00:48","ip-addresses":["2001:db8:7::48"]}]},
  {"id":18,"subnet":"2001:db8:8::/64","reservations":[{"duid":"00:01:02","ip-addresses":["2001:db8:8::5"]}],"user-context":{"keep":"me"}}]}}`

func site6(socket string) Config {
	return Config{Socket: socket, Scope: ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "2001:db8:7::/64", Zone: "lab.test.", Reverse: "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", SubnetID: 17}}
}

func TestDHCPv6Subnet(t *testing.T) {
	ctx := context.Background()
	socket, live := keaStub(t, kea6)
	c := site6(socket)
	n, err := c.Network(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range n.Reservations {
		got = append(got, r.Device+" "+r.Address)
	}
	want := []string{"00:03:00:01:02:00:00:00:00:45 2001:db8:7::45", "00:03:00:01:02:00:00:00:00:46 2001:db8:7::46", "00:03:00:01:02:00:00:00:00:46 2001:db8:7::47", "00:03:00:01:02:00:00:00:00:46 2001:db8:7100::/64", "MAC 02:00:00:00:00:48 2001:db8:7::48"}
	if !slices.Equal(got, want) || len(n.ReservationDigests) != len(n.Reservations) {
		t.Fatal(got)
	}
	if n.Lifetime != 60 || n.Options["dns-servers"] != "2001:db8:7::10" || n.Options["domain-search"] != "lab.test" || !slices.Equal(n.Pools, []string{"2001:db8:7::100/120", "2001:db8:7:0:8000::/80"}) || !slices.Equal(n.Delegated, []string{"2001:db8:7:0:8000::/80"}) {
		t.Fatalf("%+v", n)
	}
	// An entry with several addresses is never mistaken for one of ours.
	if _, err := ddi.ReservationDigest(n, ddi.Assignment{Address: "2001:db8:7::46", Device: "00:03:00:01:02:00:00:00:00:46", Name: "router."}); err == nil {
		t.Fatal("would remove a reservation that holds more than one address")
	}
	a := ddi.Assignment{Address: "2001:db8:7::50", Device: "00:03:00:01:02:00:00:00:00:07", Name: "printer-07.lab.test."}
	if err := c.Reserve(ctx, a, n.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	var before map[string]any
	json.Unmarshal([]byte(kea6), &before)
	subnets := func(m map[string]any) []any { return m["Dhcp6"].(map[string]any)["subnet6"].([]any) }
	mine := subnets(live())[0].(map[string]any)["reservations"].([]any)
	if raw, _ := json.Marshal(mine[3]); string(raw) != `{"duid":"00:03:00:01:02:00:00:00:00:07","hostname":"printer-07.lab.test","ip-addresses":["2001:db8:7::50"]}` {
		t.Fatal(string(raw))
	}
	if len(live()) != 1 || ddi.Fingerprint(subnets(live())[1]) != ddi.Fingerprint(subnets(before)[1]) || live()["Dhcp6"].(map[string]any)["subnet4"] != nil {
		t.Fatal("wrote outside its own subnet")
	}
	after, err := c.Network(ctx)
	if err != nil || after.SettingsDigest != n.SettingsDigest {
		t.Fatal("own reservation changed the policy digest", err)
	}
	digest, err := ddi.ReservationDigest(after, a)
	if err != nil || digest == "" {
		t.Fatal(digest, err)
	}
	if err := c.Unreserve(ctx, ddi.Plan{Retirement: &ddi.Retirement{ReservationDigest: digest}}, after.ConfigDigest); err != nil || len(subnets(live())[0].(map[string]any)["reservations"].([]any)) != 3 {
		t.Fatal("wrong removal", err)
	}
	// An IPv4 site on this server, or an overlapping subnet, is refused.
	four := keaSite(socket)
	if _, err := four.Network(ctx); err == nil {
		t.Fatal("read an IPv4 subnet from a DHCPv6 server")
	}
	s, _ := keaStub(t, strings.Replace(kea6, "2001:db8:8::/64", "2001:db8:7:0:1::/80", 1))
	if _, err := site6(s).Network(ctx); err == nil {
		t.Fatal("accepted an overlapping subnet")
	}
}

func TestIPv6SiteLimits(t *testing.T) {
	c := site6("/run/kea6")
	c.Authority, c.Resolver, c.API, c.KeyFile = "[2001:db8:7::10]:5300", "[2001:db8:7::10]:53", "127.0.0.1:8081", "/run/key"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	x := c
	x.NetBox = &NetBox{}
	if err := x.Validate(); err == nil || !strings.Contains(err.Error(), "IPv4 sites only") {
		t.Fatal(err)
	}
	x = c
	x.API, x.KeyFile = "", ""
	x.Cloud = &Cloud{Provider: "azure", Account: "sub/group", Forward: "lab.test", Reverse: "x.ip6.arpa", CredentialFile: "/run/a"}
	if _, err := x.Writer(Grant{Scope: x.Scope, Socket: "/run/kea6", Lock: "/run/lock", Exclusive: true, UpdateKeyFile: "/run/b"}); err == nil || !strings.Contains(err.Error(), "Azure") {
		t.Fatal(err)
	}
}
