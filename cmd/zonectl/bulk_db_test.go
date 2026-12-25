// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"fmt"
	"strings"
	"testing"

	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func TestBulkIsAllOrNothing(t *testing.T) {
	b := newBench(t)
	b.Delegated = ddi.Range{First: "192.0.2.50", Last: "192.0.2.53"}
	file := func(numbers ...int) string {
		out := "name,device,owner,reason,retire_on\n"
		for _, n := range numbers {
			out += fmt.Sprintf("printer-%d.lab.test,02:00:00:00:00:%d,Facilities,New floor,2099-01-01\n", n, n)
		}
		return out
	}
	var out bulkReport
	call := func(who, action, batch, rows, revision string, want int) string {
		t.Helper()
		var v any
		if want == 200 {
			out = bulkReport{}
			v = &out
		}
		return b.do(who, "bulk", obj{"Action": action, "Batch": batch, "Rows": rows, "Revision": revision}, want, v)
	}
	count := func(table string) string { return admin(t, b.DB.Pool, "SELECT count(*) FROM zonectl."+table) }
	call("netops", "preview", "floor-three", file(21), "", 403)
	call("developer", "preview", "floor-three", "name\n", "", 400)
	call("developer", "preview", "floor-three", file(21, 22, 23), "", 200)
	if len(out.Rows) != 3 || out.Rows[0].Address != "192.0.2.50" || out.Rows[2].Address != "192.0.2.52" || out.Revision != "" || count("claims") != "0" {
		t.Fatalf("%+v", out)
	}
	// The fifth device has no address left, and one name is used twice.
	call("developer", "preview", "floor-three", file(21, 22, 23, 24, 25), "", 200)
	if out.Rows[3].Problem != "" || out.Rows[4].Problem == "" {
		t.Fatalf("%+v", out.Rows)
	}
	call("developer", "preview", "floor-three", file(21, 21), "", 200)
	if out.Rows[1].Problem == "" {
		t.Fatal("one name twice in a batch")
	}
	call("developer", "submit", "floor-three", file(21, 21), "", 409)
	if count("claims") != "0" || count("work") != "0" {
		t.Fatal("claimed a part of a batch")
	}
	call("developer", "submit", "floor-three", file(21, 22, 23), "", 200)
	first := out.Revision
	call("developer", "submit", "floor-three", file(21, 22, 23), "", 200) // a safe repeat
	if out.Revision != first || count("work") != "3" {
		t.Fatal("a repeat changed the batch")
	}
	call("developer", "submit", "floor-three", file(21, 22), "", 409)

	call("netops", "approve", "floor-three", "", first, 403)
	call("reviewer", "approve", "floor-three", "", strings.Repeat("0", 64), 409)
	call("netops", "apply", "floor-three", "", first, 200)
	if out.Counts["proposed"] != 3 || b.values("printer-21.lab.test.") != "" {
		t.Fatal("applied without approval", out)
	}
	// Somebody takes the name of the last device. Nobody gets approved.
	b.zones.Apply("lab.test.", nil, rivalSet("printer-23.lab.test."))
	call("reviewer", "approve", "floor-three", "", first, 409)
	if admin(t, b.DB.Pool, "SELECT count(*) FROM zonectl.work WHERE state='approved'") != "0" {
		t.Fatal("approved a part of a batch")
	}
	b.zones.Apply("lab.test.", rivalSet("printer-23.lab.test."), nil)
	call("reviewer", "approve", "floor-three", "", first, 200)

	// One device meets a rival at the last moment. The others still arrive.
	b.zones.Apply("lab.test.", nil, rivalSet("printer-22.lab.test."))
	call("netops", "apply", "floor-three", "", first, 200)
	if out.Counts["awaiting-observation"] != 2 || out.Rows[1].State != "approved" || out.Rows[1].Problem == "" || b.values("printer-23.lab.test.") != "192.0.2.52" || b.values("printer-22.lab.test.") != "192.0.2.222" {
		t.Fatalf("%+v", out)
	}
	if sets, _ := b.kept(); sets != 1 {
		t.Fatal("two devices took", sets, "new configurations")
	}
	b.zones.Apply("lab.test.", rivalSet("printer-22.lab.test."), nil)
	call("netops", "apply", "floor-three", "", first, 200)
	if out.Counts["awaiting-observation"] != 3 {
		t.Fatalf("%+v", out)
	}
	if b.state(ddi.BulkID("floor-three", 0)) != "awaiting-observation" {
		t.Fatal("a device of a batch has no change of its own")
	}
	call("developer", "read", "no-such-batch", "", "", 409)
}

func rivalSet(name string) []standin.Set {
	return []standin.Set{{Name: name, Type: "A", TTL: 60, Values: []string{"192.0.2.222"}}}
}
