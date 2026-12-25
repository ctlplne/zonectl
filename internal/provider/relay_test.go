// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

// Only a class that adds other options is harmless for a reserved device.
func TestRestricts(t *testing.T) {
	const dns4 = `"option-data":[{"name":"domain-name-servers","data":"192.0.2.10"},{"name":"domain-name","data":"lab.test"}]`
	for name, x := range map[string]struct{ global, network, subnet, want string }{
		"plain":                  {``, ``, dns4, ""},
		"extra option":           {`"client-classes":[{"name":"Print","test":"x","only-if-required":false,"next-server":"0.0.0.0","option-data":[{"name":"ntp-servers","data":"192.0.2.10"}]}]`, ``, dns4, ""},
		"subnet wins":            {`"client-classes":[{"name":"Print","option-data":[{"name":"domain-name","data":"other.test"}]}]`, ``, dns4, ""},
		"class beats global":     {dns4 + `,"client-classes":[{"name":"Print","option-data":[{"name":"domain-name","data":"other.test"}]}]`, ``, ``, "Class Print can replace domain-name"},
		"class beside network":   {`"client-classes":[{"name":"Print","option-data":[{"name":"domain-name","data":"other.test"}]}]`, dns4, ``, "Class Print can replace domain-name"},
		"unnamed option":         {`"client-classes":[{"name":"Print","option-data":[{"code":6,"data":"192.0.2.9"}]}]`, ``, dns4, "an option without a name"},
		"lease time":             {`"client-classes":[{"name":"Guest","valid-lifetime":60}]`, ``, dns4, "Class Guest sets valid-lifetime"},
		"newer setting":          {`"client-classes":[{"name":"Guest","something-new":1}]`, ``, dns4, "Class Guest sets something-new"},
		"drop":                   {`"client-classes":[{"name":"DROP","test":"x"}]`, ``, dns4, "class DROP"},
		"guarded subnet":         {``, ``, dns4 + `,"client-class":"KNOWN"`, "only to clients of class KNOWN"},
		"guarded network":        {``, `"client-class":"Print"`, dns4, "only to clients of class Print"},
		"guarded subnet, Kea 3":  {``, ``, dns4 + `,"client-classes":["KNOWN","Print"]`, "only to clients of class KNOWN or Print"},
		"guarded network, Kea 3": {``, `"client-classes":["Print"]`, dns4, "only to clients of class Print"},
		"option for some, Kea 3": {``, ``, `"option-data":[{"name":"domain-name-servers","data":"192.0.2.10"},{"name":"domain-name","data":"lab.test","client-classes":["Print"]}]`, "sends domain-name only to clients of class Print"},
		"class takes it, Kea 3":  {`"client-classes":[{"name":"Print","option-data":[{"name":"domain-name","never-send":true}]}]`, ``, dns4, "Class Print can replace domain-name"},
		"rejected, Kea 3":        {`"client-classes":[{"name":"REJECT","test":"x"}]`, ``, dns4, "class REJECT"},
		"other option, Kea 3":    {``, ``, dns4[:len(dns4)-1] + `,{"name":"ntp-servers","data":"192.0.2.10","client-classes":["Print"]}]`, ""},
		"no guard, Kea 3":        {``, `"client-classes":[]`, dns4 + `,"client-classes":[]`, ""},
		"ignored everywhere":     {`"reservations-in-subnet":false`, ``, dns4, "ignores the reservations"},
		"ignored, old name":      {``, ``, dns4 + `,"reservation-mode":"disabled"`, "ignores the reservations"},
		"only global, old name":  {``, `"reservation-mode":"global"`, dns4, "ignores the reservations"},
		"subnet turns it on":     {`"reservations-in-subnet":false`, ``, dns4 + `,"reservations-in-subnet":true`, ""},
		"network turns it off":   {`"reservations-in-subnet":true`, `"reservations-in-subnet":false`, dns4, "ignores the reservations"},
		"other identifiers only": {`"host-reservation-identifiers":["circuit-id"]`, ``, dns4, "by hw-address"},
		"usual identifiers":      {`"host-reservation-identifiers":["hw-address","duid"]`, ``, dns4, ""},
	} {
		join := func(parts ...string) string {
			var out []string
			for _, p := range parts {
				if p != "" {
					out = append(out, p)
				}
			}
			return "{" + strings.Join(out, ",") + "}"
		}
		sub := join(`"id":7,"subnet":"192.0.2.0/24"`, x.subnet)
		var c Config4
		if err := json.Unmarshal([]byte(`{"Dhcp4":`+join(x.global, `"shared-networks":[`+join(`"name":"floor"`, x.network, `"subnet4":[`+sub+`]`)+`]`)+`}`), &c); err != nil {
			t.Fatal(name, err)
		}
		in := c.Dhcp4.Shared[0]
		got := strings.Join(c.restricts(in, in.Subnets[0]), "; ")
		if (x.want == "") != (got == "") || !strings.Contains(got, x.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	var six Config4
	if err := json.Unmarshal([]byte(`{"Dhcp4":{"host-reservation-identifiers":["hw-address"]}}`), &six); err != nil || len(six.restricts(network4{}, subnet4{Subnet: "2001:db8:7::/64"})) != 1 {
		t.Fatal("DHCPv6 needs the DUID", err)
	}
}

func TestRelayProjection(t *testing.T) {
	const config = `{"Dhcp4":{"client-classes":[{"name":"LabPrint","test":"private expression","option-data":[{"name":"ntp-servers","data":"192.0.2.10"},{"name":"vendor-encapsulated-options","data":"private value"}]}],"subnet4":[{"relay":{"ip-addresses":["192.0.2.1"]},"option-data":[{"name":"routers","data":"192.0.2.1"}]}]}}`
	var c Config4
	if e := json.Unmarshal([]byte(config), &c); e != nil {
		t.Fatal(e)
	}
	var d ddi.DHCP
	if err := c.policy(network4{}, c.Dhcp4.Subnets[0], &d); err != nil || len(d.Relays) != 1 || d.Relays[0] != "192.0.2.1" || d.Options["routers"] != "192.0.2.1" || len(d.Classes) != 1 || d.Classes[0].Name != "LabPrint" || d.Classes[0].Options["ntp-servers"] != "192.0.2.10" {
		t.Fatal(d, err)
	}
	out, _ := json.Marshal(d)
	if strings.Contains(string(out), "private") {
		t.Fatal("retained private expression or unsupported option")
	}
	for _, addr := range [][]string{{"::1"}, {"0.0.0.0"}, {"not-an-address"}, {"192.0.2.1", "192.0.2.1"}} {
		c.Dhcp4.Subnets[0].Relay.Addresses = addr
		if c.policy(network4{}, c.Dhcp4.Subnets[0], &ddi.DHCP{}) == nil {
			t.Fatal("accepted invalid relays")
		}
	}
	c.Dhcp4.Subnets[0].Relay.Addresses = nil
	// Kea 3 can keep an option from everyone, or give it to some clients only.
	c.Dhcp4.Options = []option4{{Name: "domain-name", Data: "lab.test"}, {Name: "domain-search", Data: "lab.test"}, {Name: "ntp-servers", Data: "192.0.2.9", Classes: []string{"LabPrint"}}}
	c.Dhcp4.Subnets[0].Options = []option4{{Name: "domain-name", Never: true}}
	d = ddi.DHCP{}
	if err := c.policy(network4{}, c.Dhcp4.Subnets[0], &d); err != nil || len(d.Options) != 1 || d.Options["domain-search"] != "lab.test" {
		t.Fatal(d.Options, err)
	}
	c.Dhcp4.Classes = append(c.Dhcp4.Classes, c.Dhcp4.Classes[0])
	if c.policy(network4{}, c.Dhcp4.Subnets[0], &ddi.DHCP{}) == nil {
		t.Fatal("accepted duplicate class")
	}
}
