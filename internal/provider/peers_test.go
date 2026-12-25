// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"
	"zonectl/internal/ddi"
)

func TestNoPairWriter(t *testing.T) {
	c := Config{Scope: ddi.Scope{Tenant: "test", Site: "lab", Domain: "internal", View: "internal", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", Prefix: "192.0.2.0/24", SubnetID: 7},
		Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53", API: "127.0.0.1:8081", Socket: "/run/primary", KeyFile: "/run/key"}
	grant := Grant{Scope: c.Scope, Lock: "/run/lock", Socket: "/run/write", API: "127.0.0.1:8083", Exclusive: true}
	if _, err := c.Writer(grant); err != nil {
		t.Fatal("invalid grant fixture", err)
	}
	for _, invalid := range []string{c.Socket, "relative"} {
		c.PeerSocket = invalid
		if c.Validate() == nil {
			t.Fatal("invalid peer socket", invalid)
		}
	}
	c.PeerSocket = "/run/standby"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Writer(grant); err == nil {
		t.Fatal("granted single-peer writer for an HA scope")
	}
}
