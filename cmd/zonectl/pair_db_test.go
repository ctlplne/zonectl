// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/standin"
	"zonectl/internal/store"
)

// paired gives the bench two DHCP servers that work as a pair.
func paired(t *testing.T, mode, second string) (*bench, *standin.KeaPair) {
	t.Helper()
	b := newBench(t)
	dir, err := os.MkdirTemp("", "zp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	config, _ := json.Marshal(b.kea)
	p, err := standin.NewKeaPair(dir, mode, second, string(config), 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	b.Provider.Socket, b.Provider.PeerSocket = p.First.Socket, p.Second.Socket
	return b, p
}

func (b *bench) grantPair(p *standin.KeaPair) {
	b.t.Helper()
	b.Execution.Socket, b.Execution.PeerSocket = p.First.Socket, p.Second.Socket
	if err := b.Provider.Manage(b.Execution); err != nil {
		b.t.Fatal(err)
	}
}

func addresses(p *standin.KeaPair, x *standin.KeaServer) (out []string) {
	for _, r := range p.Subnet(x)["reservations"].([]any) {
		out = append(out, r.(map[string]any)["ip-address"].(string))
	}
	return out
}

func TestDeviceOnARedundantPair(t *testing.T) {
	for mode, second := range map[string]string{"hot-standby": "standby", "load-balancing": "secondary"} {
		t.Run(mode, func(t *testing.T) {
			b, p := paired(t, mode, second)
			ask := obj{"ID": "printer-07-001", "Request": obj{"Name": "printer-07.lab.test", "Device": "02:00:00:00:00:07", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}
			contains(t, b.do("developer", "request", ask, 409, nil), "redundant DHCP is read-only here")
			b.grantPair(p)
			w := b.approved("printer-07-001", "07")
			if !strings.HasSuffix(w.Plan.Steps[1].After, "at kea1 and kea2") {
				t.Fatal(w.Plan.Steps)
			}
			apply := obj{"ID": w.Plan.ID, "Revision": w.Revision}
			// The second server has the change, and the first one breaks.
			p.Refused(p.First, "config-set", "out of memory")
			contains(t, b.do("netops", "apply", apply, 409, nil), "At kea1: Kea refused config-set: out of memory")
			if len(addresses(p, p.First)) != 0 || len(addresses(p, p.Second)) != 1 {
				t.Fatal(addresses(p, p.First), addresses(p, p.Second))
			}
			// Nobody else builds on a pair that differs.
			next := obj{"ID": "printer-08-001", "Request": obj{"Name": "printer-08.lab.test", "Device": "02:00:00:00:00:08", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}
			b.do("developer", "request", next, 409, nil)
			p.Refused(p.First, "config-set", "")
			p.Steps()
			b.do("netops", "apply", apply, 200, &w)
			if w.State != "awaiting-observation" || b.values("printer-07.lab.test.") != "192.0.2.50" {
				t.Fatal(w.State, b.values("printer-07.lab.test."))
			}
			steps := p.Steps()
			if !slices.Equal(addresses(p, p.First), []string{"192.0.2.50"}) || !slices.Equal(addresses(p, p.Second), []string{"192.0.2.50"}) || strings.Contains(steps, "kea2 config-set") || p.First.Kept != 1 || p.Second.Kept != 1 {
				t.Fatal("the change went on in another way than expected: ", steps)
			}
			if raw := b.do("netops", "history", nil, 200, nil); !strings.Contains(raw, `"Server":"kea2"`) || !strings.Contains(raw, w.Revision+`/config-set/kea1`) {
				t.Fatal("the history does not name the servers")
			}
			// A change that someone makes at one server only stops everything.
			p.Subnet(p.Second)["reservations"] = []any{}
			if raw := b.do("netops", "refresh", "address,name,device,owner\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,Facilities\n", 200, nil); !strings.Contains(raw, "differ between Kea peers: the reservation of 192.0.2.50.") {
				t.Fatal("nobody is told that the servers differ")
			}
			b.do("developer", "request", next, 409, nil)
			b.do("netops", "apply", apply, 200, nil)
			if len(p.Unanswered) > 0 && mode == "load-balancing" {
				t.Fatal("for a while nobody answered the devices of", p.Unanswered)
			}
		})
	}
}

func TestRetirementOnARedundantPair(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	b.grantPair(p)
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	now := time.Now().Unix()
	p.Lock()
	p.Leases = []any{map[string]any{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": now, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	p.Unlock()
	b.do("client", "observe", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Location": "bench/internal", "Device": "02:00:00:00:00:07", "Address": "192.0.2.50", "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": "192.0.2.50", "Reverse": "printer-07.lab.test",
		"Lifetime": 28800, "Bound": now - 20, "Renewed": now, "Queried": now}, 200, nil)
	b.do("developer", "retire", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "gone"}, 200, &w)
	b.do("reviewer", "review", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, &w)
	withdraw := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	p.Refused(p.First, "config-set", "out of memory")
	contains(t, b.do("netops", "withdraw", withdraw, 409, nil), "At kea1: Kea refused config-set")
	if len(addresses(p, p.First)) != 1 || len(addresses(p, p.Second)) != 0 {
		t.Fatal(addresses(p, p.First), addresses(p, p.Second))
	}
	p.Refused(p.First, "config-set", "")
	b.do("netops", "withdraw", withdraw, 200, &w)
	if len(addresses(p, p.First))+len(addresses(p, p.Second)) != 0 || w.State != "on-hold" || p.First.Kept != 2 || p.Second.Kept != 2 {
		t.Fatal(w.State, p.First.Kept, p.Second.Kept)
	}
}

func TestDHCPSettingsOnARedundantPair(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	if r := b.zone("client", "?q=pool"); len(r.Sets) != 1 || !strings.Contains(r.Sets[0].Keeper, "zonectl changes both servers together") {
		t.Fatalf("%+v", r.Sets)
	}
	b.grantPair(p)
	const sheet = "name,type,value\nrouters,DHCP,192.0.2.1\nlease-time,DHCP,3600"
	c := b.askRecords("developer", "rec-pair-01", sheet)
	b.records("reviewer", step("approve", c))
	p.Refused(p.First, "config-set", "out of memory")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "At kea1: Kea refused config-set")
	if option(p.Subnet(p.Second), "routers") != "192.0.2.1" || option(p.Subnet(p.First), "routers") != "" {
		t.Fatal("the second server does not come first")
	}
	if r := b.zone("client", ""); len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "kea2 and kea1 have different settings for this subnet: lease-time, routers.") {
		t.Fatalf("%q", r.Problems)
	}
	contains(t, b.do("reviewer", "records", step("cancel", c), 409, nil), "One server of the DHCP pair has this change already.")
	contains(t, b.do("developer", "records", preview("name,type,value\nntp-servers,DHCP,192.0.2.5"), 409, nil), "Make them equal first")
	p.Refused(p.First, "config-set", "")
	if c = b.records("netops", step("apply", c)); c.State != "verified" {
		t.Fatalf("%+v", c)
	}
	if option(p.Subnet(p.First), "routers") != "192.0.2.1" || p.First.Kept != 1 || p.Second.Kept != 1 {
		t.Fatal("one server does not have the change for good")
	}
	raw := b.do("netops", "history", nil, 200, nil)
	for _, want := range []string{"routers at kea2", "routers at kea1"} {
		if !strings.Contains(raw, "the DHCP setting "+want) {
			t.Error("the history lacks", want)
		}
	}
	var list []store.Work
	b.do("netops", "changes", nil, 200, &list)
	if len(list) != 0 || len(p.Unanswered) > 0 {
		t.Fatal(list, p.Unanswered)
	}
}
