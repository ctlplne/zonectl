// SPDX-License-Identifier: BUSL-1.1

package stack

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

func example(t *testing.T) Profile {
	t.Helper()
	raw, err := os.ReadFile("../../examples/stack.json")
	if err != nil {
		t.Fatal(err)
	}
	var p Profile
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStackFiles(t *testing.T) {
	files, sites, run, err := Build(example(t), "synthetic-key")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 2 || sites[0].Provider.Scope.Reverse != "2.0.192.in-addr.arpa." || sites[1].Provider.Scope.Reverse != "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." || sites[1].Provider.Resolver != "[2001:db8:7::10]:53" {
		t.Fatal(sites)
	}
	for _, s := range sites {
		if !s.Grant.Exclusive || s.Grant.Scope != s.Provider.Scope || s.Grant.Socket != s.Provider.Socket || s.Grant.Lock == "" {
			t.Fatal("no usable grant", s)
		}
		if _, err := s.Provider.Writer(s.Grant); err != nil {
			t.Fatal(err)
		}
	}
	if sites[0].Grant.Lock == sites[1].Grant.Lock {
		t.Fatal("two Kea services share a lock")
	}
	if a := sites[0].Provider.Access; a == nil || !a.Forwarding || sites[1].Provider.Access != nil {
		t.Fatal("one site looks after the resolver", a)
	}
	names := string(files["etc/powerdns/recursor.d/00-zonectl.conf"].Data)
	for _, want := range []string{"webserver-address=127.0.0.1\nwebserver-port=8082\napi-key=synthetic-key\napi-config-dir=/etc/powerdns/recursor.d\n", "local-address=127.0.0.1,192.0.2.10,2001:db8:7::10\n", "allow-from=127.0.0.0/8,192.0.2.0/24,2001:db8:7::/64\n", "forward-zones=office.example=127.0.0.1:5300,2.0.192.in-addr.arpa=127.0.0.1:5300,0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa=127.0.0.1:5300\n", "forward-zones-recurse=.=198.51.100.53\n", "dnssec=validate\n", "security-poll-suffix=\n"} {
		if !strings.Contains(names, want) {
			t.Errorf("the resolver lacks %q in\n%s", want, names)
		}
	}
	trust := string(files["etc/powerdns/zonectl.lua"].Data)
	if strings.Count(trust, "addNTA(") != 3 || !strings.Contains(trust, "rootkeys.lua") {
		t.Error(trust)
	}
	for name, family := range map[string]string{"etc/kea/kea-dhcp4.conf": "Dhcp4", "etc/kea/kea-dhcp6.conf": "Dhcp6"} {
		var conf map[string]map[string]any
		if err := json.Unmarshal(files[name].Data, &conf); err != nil || conf[family]["control-socket"] == nil || conf[family]["valid-lifetime"] != float64(28800) {
			t.Error(name, err, conf)
		}
	}
	// A secret stands only where few may read it, and never in the scripts.
	for name, f := range files {
		if strings.Contains(string(f.Data), "synthetic-key") && (f.Mode != "0640" || f.User != "root") {
			t.Error("everyone can read the key in", name)
		}
	}
	for _, name := range []string{"server", "settings", "README.txt"} {
		if len(run[name]) == 0 || strings.Contains(string(run[name]), "synthetic-key") {
			t.Error("missing, or with a key:", name)
		}
	}
	if !strings.Contains(string(run["settings"]), "ADDRESS6=2001:db8:7::10\n") {
		t.Error(string(run["settings"]))
	}
}

func TestSmallStack(t *testing.T) {
	p := example(t)
	p.IPv6, p.Router, p.Forwarders, p.Public, p.LeaseHours, p.Networks = nil, "", nil, true, 0, []string{"198.51.100.0/24"}
	files, sites, run, err := Build(p, "k")
	if err != nil || len(sites) != 1 {
		t.Fatal(err)
	}
	if _, six := files["etc/kea/kea-dhcp6.conf"]; six || !strings.Contains(string(run["settings"]), "ADDRESS6=\n") {
		t.Error("IPv6 without a wish for it")
	}
	names := string(files["etc/powerdns/recursor.d/00-zonectl.conf"].Data)
	if !strings.Contains(names, "\nforward-zones-recurse=\n") || !strings.Contains(names, ",198.51.100.0/24\n") || strings.Contains(string(files["etc/powerdns/zonectl.lua"].Data), "office.example") {
		t.Error(names)
	}
	if strings.Contains(string(files["etc/kea/kea-dhcp4.conf"].Data), "routers") {
		t.Error("a router that nobody named")
	}
}

func TestSharedPoolEndpoint(t *testing.T) {
	for _, tc := range []struct {
		v6       bool
		endpoint string
	}{
		{false, "192.0.2.100"},
		{true, "2001:db8:7::1000"},
	} {
		p := example(t)
		if tc.v6 {
			p.IPv6.Delegated.Last = tc.endpoint
		} else {
			p.Delegated.Last = tc.endpoint
		}
		_, _, _, err := Build(p, "synthetic-key")
		if err == nil || !strings.Contains(err.Error(), "Delegated overlaps Pool at "+tc.endpoint) {
			t.Errorf("expected the shared endpoint %s, got %v", tc.endpoint, err)
		}
	}
}

func TestStackRefuses(t *testing.T) {
	for name, change := range map[string]func(*Profile){
		"a command as a site":             func(p *Profile) { p.Site = "x;reboot" },
		"a command as a card":             func(p *Profile) { p.Interface = "eth0 $(reboot)" },
		"no tenant":                       func(p *Profile) { p.Tenant = "" },
		"an address outside":              func(p *Profile) { p.Address = "198.51.100.1" },
		"a router that is the server":     func(p *Profile) { p.Router = p.Address },
		"a pool over the server":          func(p *Profile) { p.Pool = ddi.Range{First: "192.0.2.5", Last: "192.0.2.15"} },
		"a pool over the router":          func(p *Profile) { p.Pool = ddi.Range{First: "192.0.2.1", Last: "192.0.2.5"} },
		"a pool outside":                  func(p *Profile) { p.Pool = ddi.Range{First: "198.51.100.5", Last: "198.51.100.9"} },
		"fixed addresses in the pool":     func(p *Profile) { p.Delegated.Last = "192.0.2.120" },
		"fixed addresses over the server": func(p *Profile) { p.Delegated.First = "192.0.2.9" },
		"a zone without its dot":          func(p *Profile) { p.Zone = "office.example" },
		"a zone with a second line":       func(p *Profile) { p.Zone = "office.example.\nlaunch=pipe" },
		"a reverse zone of others":        func(p *Profile) { p.Reverse = "9.0.192.in-addr.arpa." },
		"itself as another resolver":      func(p *Profile) { p.Forwarders = []string{p.Address} },
		"the whole internet as clients":   func(p *Profile) { p.Networks = []string{"0.0.0.0/0"} },
		"leases of a year":                func(p *Profile) { p.LeaseHours = 8760 },
		"a prefix with host bits":         func(p *Profile) { p.Prefix = "192.0.2.7/24" },
		"delegation inside the prefix":    func(p *Profile) { p.IPv6.Delegation = "2001:db8:7::/80"; p.IPv6.DelegatedBits = 96 },
		"IPv6 outside its prefix":         func(p *Profile) { p.IPv6.Address = "2001:db8:8::1" },
	} {
		p := example(t)
		six := *p.IPv6
		p.IPv6 = &six
		change(&p)
		if _, _, _, err := Build(p, "k"); err == nil {
			t.Error("accepted", name)
		}
	}
}
