package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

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
	c.Dhcp4.Classes = append(c.Dhcp4.Classes, c.Dhcp4.Classes[0])
	if c.policy(network4{}, c.Dhcp4.Subnets[0], &ddi.DHCP{}) == nil {
		t.Fatal("accepted duplicate class")
	}
}
