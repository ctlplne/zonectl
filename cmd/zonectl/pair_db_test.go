// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"encoding/json"
	"errors"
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
	contains(t, b.do("reviewer", "records", step("cancel", c), 409, nil), "One server of the DHCP pair has this change already. Publish this change again, which finishes it.")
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

// A pair takes half a minute for each new configuration, so a batch needs one.
func TestBatchOnARedundantPair(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	b.grantPair(p)
	rows := "name,device,owner,reason,retire_on\n"
	for _, n := range []string{"21", "22", "23", "24"} {
		rows += "printer-" + n + ".lab.test,02:00:00:00:00:" + n + ",Facilities,New floor,2099-01-01\n"
	}
	var out bulkReport
	call := func(who, action string) {
		t.Helper()
		revision := out.Revision
		out = bulkReport{}
		b.do(who, "bulk", obj{"Action": action, "Batch": "floor-four", "Rows": map[bool]string{true: rows}[action == "submit"], "Revision": revision}, 200, &out)
	}
	call("developer", "submit")
	call("reviewer", "approve")
	p.Refused(p.First, "config-set", "out of memory")
	call("netops", "apply")
	if out.Counts["reserving"] != 4 || len(addresses(p, p.Second)) != 4 || len(addresses(p, p.First)) != 0 || !strings.Contains(out.Rows[0].Problem, "out of memory") {
		t.Fatalf("%+v", out)
	}
	p.Refused(p.First, "config-set", "")
	// One device goes on by itself, although the servers still differ about the others.
	b.do("netops", "apply", obj{"ID": out.Rows[2].ID, "Revision": out.Rows[2].Revision}, 200, nil)
	if !slices.Equal(addresses(p, p.First), []string{"192.0.2.52"}) {
		t.Fatal(addresses(p, p.First))
	}
	p.Steps()
	call("netops", "read")
	for range 5 {
		if call("netops", "apply"); out.Counts["awaiting-observation"] == 4 {
			break
		}
	}
	steps := p.Steps()
	if out.Counts["awaiting-observation"] != 4 || len(addresses(p, p.First)) != 4 || strings.Count(steps, "kea1 config-set") != 1 || strings.Contains(steps, "kea2 config-set") {
		t.Fatalf("%+v %s", out, steps)
	}
	if raw := b.do("netops", "history", nil, 200, nil); strings.Count(raw, `"Together":"4"`) != 8 || strings.Count(raw, `"Together":"3"`) != 3 {
		t.Fatal("the history does not tell what was written together", strings.Count(raw, `"Together":"4"`), strings.Count(raw, `"Together":"3"`))
	}
}

func (b *bench) freeze(id string) {
	b.t.Helper()
	b.do("netops", "freeze", obj{"ID": id, "From": stamp(-time.Minute), "Until": stamp(time.Hour), "Reason": "Quarter end"}, 200, nil)
}

// An older history cannot tell what became of a change that has reached one server
// only. A person has to know that this is the reason, and which device it is.
func TestRestoreNamesAPairThatDiffers(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	b.grantPair(p)
	w := b.approved("printer-07-001", "07")
	p.Refused(p.First, "config-set", "out of memory")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 409, nil)
	contains(t, b.do("netops", "restore", nil, 409, nil), "Nothing can be reconciled before both DHCP servers agree. The supported subnet settings or reservations differ between Kea peers: the reservation of 192.0.2.50. Correct this at the servers and compare again.")
}

// Two servers must not stay unequal. Once one of them has a change, the other one
// gets it too, also while changes are frozen.
func TestPairGoesOnInAFreeze(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	b.grantPair(p)
	w := b.approved("printer-07-001", "07")
	next := b.approved("printer-08-001", "08")
	apply := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	p.Refused(p.First, "config-set", "out of memory")
	b.do("netops", "apply", apply, 409, nil)
	p.Refused(p.First, "config-set", "")
	b.freeze("freeze-0001")
	contains(t, b.do("netops", "apply", obj{"ID": next.Plan.ID, "Revision": next.Revision}, 409, nil), "frozen")
	// What somebody has done by hand at one server is no beginning of ours.
	p.Lock()
	list := p.Second.Config["Dhcp4"].(map[string]any)["subnet4"].([]any)[0].(map[string]any)
	before := list["reservations"].([]any)
	list["reservations"] = append(slices.Clone(before), map[string]any{"hw-address": next.Plan.Claim.Device, "ip-address": next.Plan.Claim.Address, "hostname": "printer-08.lab.test"})
	p.Unlock()
	contains(t, b.do("netops", "apply", obj{"ID": next.Plan.ID, "Revision": next.Revision}, 409, nil), "frozen")
	p.Lock()
	list["reservations"] = before
	p.Unlock()
	b.do("netops", "apply", apply, 200, nil)
	if len(addresses(p, p.First)) != 1 || len(addresses(p, p.Second)) != 1 {
		t.Fatal(addresses(p, p.First), addresses(p, p.Second))
	}
	b.do("reviewer", "unfreeze", obj{"ID": "freeze-0001", "Reason": "Over"}, 200, nil)
	c := b.askRecords("developer", "rec-pair-01", "name,type,value\nrouters,DHCP,192.0.2.1")
	b.records("reviewer", step("approve", c))
	p.Refused(p.First, "config-set", "out of memory")
	b.do("netops", "records", step("apply", c), 409, nil)
	p.Refused(p.First, "config-set", "")
	b.freeze("freeze-0002")
	if c = b.records("netops", step("apply", c)); c.State != "verified" || option(p.Subnet(p.First), "routers") != "192.0.2.1" {
		t.Fatalf("%+v", c)
	}
}

// A server that starts again before it has kept a change knows nothing of it. The
// change is not done then, and repeating the step brings it back.
func TestServerThatForgets(t *testing.T) {
	b, p := paired(t, "hot-standby", "standby")
	b.grantPair(p)
	forgets := func(x *standin.KeaServer) {
		p.Restart(x)
		p.Refused(x, "config-write", "")
		p.Steps()
	}
	w := b.approved("printer-07-001", "07")
	apply := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	p.Refused(p.Second, "config-write", "Permission denied")
	contains(t, b.do("netops", "apply", apply, 409, nil), "The second server of the pair could not keep it")
	forgets(p.Second)
	b.do("netops", "apply", apply, 200, &w)
	if steps := p.Steps(); len(addresses(p, p.Second)) != 1 || strings.Contains(steps, "kea1 config-set") || p.Second.Kept != 1 {
		t.Fatal(addresses(p, p.Second), steps)
	}

	c := b.askRecords("developer", "rec-pair-01", "name,type,value\nrouters,DHCP,192.0.2.1\nlease-time,DHCP,3600")
	b.records("reviewer", step("approve", c))
	p.Refused(p.Second, "config-write", "Permission denied")
	contains(t, b.do("netops", "records", step("apply", c), 409, nil), "could not keep them for its next start")
	forgets(p.Second)
	if c = b.records("netops", step("apply", c)); c.State != "verified" || option(p.Subnet(p.Second), "routers") != "192.0.2.1" || option(p.Subnet(p.First), "routers") != "192.0.2.1" {
		t.Fatalf("a change that one server lacks counts as done: %+v", c)
	}
	if raw := b.do("netops", "history", nil, 200, nil); strings.Count(raw, "routers at kea2") != 2 || strings.Count(raw, "routers at kea1") != 1 {
		t.Fatal("the history names the wrong servers")
	}

	now := time.Now().Unix()
	p.Lock()
	p.Leases = []any{map[string]any{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": now, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	p.Unlock()
	b.do("client", "observe", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Location": "bench/internal", "Device": "02:00:00:00:00:07", "Address": "192.0.2.50", "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": "192.0.2.50", "Reverse": "printer-07.lab.test",
		"Lifetime": 28800, "Bound": now - 20, "Renewed": now, "Queried": now}, 200, nil)
	b.do("developer", "retire", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "gone"}, 200, &w)
	b.do("reviewer", "review", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, &w)
	withdraw := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	p.Refused(p.Second, "config-write", "Permission denied")
	b.do("netops", "withdraw", withdraw, 409, nil)
	forgets(p.Second)
	if len(addresses(p, p.Second)) != 1 {
		t.Fatal("the stand-in keeps what it never wrote")
	}
	b.do("netops", "withdraw", withdraw, 200, &w)
	if w.State != "on-hold" || len(addresses(p, p.First))+len(addresses(p, p.Second)) != 0 {
		t.Fatal(w.State, addresses(p, p.First), addresses(p, p.Second))
	}
}

func TestSingleServerThatForgets(t *testing.T) {
	b := newBench(t)
	w := b.approved("printer-07-001", "07")
	b.refuseKea("config-write")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 409, nil)
	b.subnet()["reservations"] = []any{}
	b.refuseKea("")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, &w)
	if sets, files := b.kept(); w.State != "awaiting-observation" || len(b.subnet()["reservations"].([]any)) != 1 || sets != 2 || files != 1 {
		t.Fatal(w.State, b.subnet()["reservations"], sets, files)
	}
	// Once Kea had kept it, somebody took it away on purpose.
	next := b.approved("printer-08-001", "08")
	b.cloud.Set(func(s *standin.Server) {
		s.Before = func(typ string) error {
			if typ == "PTR" {
				return errors.New("silent")
			}
			return nil
		}
	})
	b.do("netops", "apply", obj{"ID": next.Plan.ID, "Revision": next.Revision}, 409, nil)
	b.cloud.Set(func(s *standin.Server) { s.Before = nil })
	b.subnet()["reservations"] = b.subnet()["reservations"].([]any)[:1]
	contains(t, b.do("netops", "apply", obj{"ID": next.Plan.ID, "Revision": next.Revision}, 409, nil), "Provider state or prerequisites changed")
}

// The sockets for writing can be named in another order than those for reading.
func TestWriteSocketsInAnotherOrder(t *testing.T) {
	b, p := paired(t, "load-balancing", "secondary")
	b.Execution.Socket, b.Execution.PeerSocket = p.Second.Socket, p.First.Socket
	if err := b.Provider.Manage(b.Execution); err != nil {
		t.Fatal(err)
	}
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	if len(addresses(p, p.First)) != 1 || len(addresses(p, p.Second)) != 1 || len(p.Unanswered) > 0 {
		t.Fatal(addresses(p, p.First), addresses(p, p.Second), p.Unanswered)
	}
}
