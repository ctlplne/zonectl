// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
)

// These configurations are ordinary on production servers and absent from the
// synthetic labs.

func realSnapshot(t *testing.T, config string) (Config, ddi.Snapshot) {
	t.Helper()
	socket, _ := keaStub(t, config)
	c := keaSite(socket)
	n, err := c.Network(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n.Leases = []ddi.Lease{}
	now := time.Now()
	s := ddi.Snapshot{Scope: c.Scope, Network: n, Plan: []ddi.Assignment{{Address: "192.0.2.9", Name: "x.lab.test.", Device: "02:00:00:00:00:99", Owner: "F"}}}
	for _, name := range []string{"PowerDNS lab.test.", "PowerDNS 2.0.192.in-addr.arpa.", "Kea subnet", "Kea leases"} {
		s.Sources = append(s.Sources, ddi.Source{System: name, Location: "s/v", Observed: now, Expires: now.Add(time.Minute)})
	}
	for _, z := range []string{c.Scope.Zone, c.Scope.Reverse} {
		s.Records = append(s.Records, ddi.Record{Zone: z, Name: z, Type: "SOA", Values: []string{"a. b. 1 2 3 4 5"}})
	}
	return c, s
}

func ask(s ddi.Snapshot) (ddi.Plan, error) {
	return ddi.Propose(s, ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"}, nil, ddi.Request{Name: "printer-07.lab.test", Device: "02:00:00:00:00:07", Owner: "F", Reason: "r", RetireOn: "2099-01-01"}, "dev", "request-1", time.Now())
}

func TestReservationsOfOtherKinds(t *testing.T) {
	const mine = `{"hw-address":"02:00:00:00:00:45","ip-address":"192.0.2.45","hostname":"plotter"}`
	_, s := realSnapshot(t, strings.Replace(sharedKea, mine, mine+`,
	 {"client-id":"01:11:22:33:44:55:66","ip-address":"192.0.2.50","hostname":"phone"},
	 {"circuit-id":"'port-7'","ip-address":"192.0.2.51"},
	 {"hw-address":"02:00:00:00:00:46","hostname":"options-only","option-data":[]}`, 1))
	p, err := ask(s)
	if err != nil || p.Claim.Address != "192.0.2.52" {
		t.Fatal("other kinds of reservation must hold their address and block nothing else", p.Claim, err)
	}
}

func TestReservationsInADatabase(t *testing.T) {
	for _, setting := range []string{`"hosts-database":{"type":"mysql","name":"kea"},`, `"hosts-databases":[{"type":"postgresql"}],`,
		`"config-control":{"config-databases":[{"type":"mysql"}]},`, `"hooks-libraries":[{"library":"/usr/lib/kea/hooks/libdhcp_radius.so"}],`} {
		_, s := realSnapshot(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"Dhcp4":{`+setting, 1))
		if _, err := ask(s); err == nil || !strings.Contains(err.Error(), "outside its configuration") {
			t.Error("offered an address although Kea has reservations elsewhere", setting, err)
		}
	}
	for _, setting := range []string{`"hosts-databases":[],`, `"config-control":{"config-databases":[]},`, `"hooks-libraries":[{"library":"/usr/lib/kea/hooks/libdhcp_lease_cmds.so"}],`} {
		_, s := realSnapshot(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"Dhcp4":{`+setting, 1))
		if _, err := ask(s); err != nil {
			t.Error("refused a server without another source", setting, err)
		}
	}
}

func TestSubnetWithoutDynamicPool(t *testing.T) {
	const pools = `"pools":[{"pool":"192.0.2.100-192.0.2.149"}],`
	_, s := realSnapshot(t, strings.Replace(sharedKea, pools, `"pools":[],`, 1))
	if p, err := ask(s); err != nil || p.Claim.Address != "192.0.2.50" {
		t.Fatal(p.Claim, err)
	}
	_, s = realSnapshot(t, strings.Replace(sharedKea, pools, "", 1))
	if _, err := ask(s); err == nil {
		t.Fatal("a server that reports no pools at all says nothing about them")
	}
}

func TestConfigurationHashIsNotSentBack(t *testing.T) {
	socket, live := keaStub(t, strings.Replace(sharedKea, `{"Dhcp4":{`, `{"hash":"ABC123","Dhcp4":{`, 1))
	c := keaSite(socket)
	n, err := c.Network(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Reserve(context.Background(), ddi.Assignment{Address: "192.0.2.50", Device: "02:00:00:00:00:07", Name: "p.lab.test."}, n.ConfigDigest); err != nil {
		t.Fatal(err)
	}
	if _, sent := live()["hash"]; sent {
		t.Fatal("an old hash was written back with a new configuration")
	}
}

// From 2.4 on, Kea keeps the lease of a device that signed off, with a lifetime
// of 0. One such device must not make a whole site unreadable.
func TestReleasedLease(t *testing.T) {
	const lease = `{"ip-address":"192.0.2.%d","hw-address":"02:00:00:00:00:%02d","cltt":1700000000,"valid-lft":%s,"state":%d,"subnet-id":7}`
	for i, state := range []int{0, 3} {
		socket, _ := keaStub(t, `{"test-leases":[`+fmt.Sprintf(lease, 60, 60, "3600", 0)+","+fmt.Sprintf(lease, 61, 61, "0", state)+`]}`)
		l, err := keaSite(socket).Leases(context.Background())
		if err != nil || len(l) != 2 || l[1].End != l[1].Start || l[1].State != state {
			t.Fatal(i, l, err)
		}
	}
	socket, _ := keaStub(t, `{"test-leases":[`+fmt.Sprintf(lease, 60, 60, "-1", 0)+`]}`)
	if _, err := keaSite(socket).Leases(context.Background()); err == nil {
		t.Fatal("accepted a lifetime that cannot be")
	}
}

func TestManyLeases(t *testing.T) {
	var b strings.Builder
	pad := strings.Repeat("x", 900) // stands for user-context and long client IDs
	for i := range 12000 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"ip-address":"198.18.%d.%d","hw-address":"02:00:00:00:%02x:%02x","cltt":1700000000,"valid-lft":3600,"state":0,"subnet-id":7,"pad":"%s"}`, i>>8, i&255, i>>8, i&255, pad)
	}
	// This is about the size of the answer, not about how busy this machine is.
	pause, whole := keaPause, maxReplyTime
	keaPause, maxReplyTime = time.Minute, 3*time.Minute
	defer func() { keaPause, maxReplyTime = pause, whole }()
	socket, _ := keaStub(t, `{"test-leases":[`+b.String()+`]}`)
	c := keaSite(socket)
	c.Scope.Prefix, c.Scope.Reverse = "198.18.0.0/16", "18.198.in-addr.arpa."
	if l, err := c.Leases(context.Background()); err != nil || len(l) != 12000 {
		t.Fatal(len(l), err)
	}
}
