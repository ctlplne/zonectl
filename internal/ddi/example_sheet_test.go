// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"os"
	"slices"
	"testing"
)

// The example in the README must stay loadable.
func TestExampleSheet(t *testing.T) {
	raw, err := os.ReadFile("../../examples/networks.csv")
	if err != nil {
		t.Fatal(err)
	}
	n := planned(t, string(raw))
	if len(n.Blocks()) != 8 {
		t.Error(list(n))
	}
	for _, sheet := range []string{"action,domain,prefix,length\nnext,office,198.18.0.0/16,26\nsplit,office,192.0.2.0/24,25", "action,domain,prefix,length\nedit,office,192.0.2.0/24,\nsplit,office,192.0.2.0/24,25\nmerge,office,192.0.2.0/24,\nnext,office,198.18.0.0/16,26"} {
		if _, err := n.Change(steps(t, sheet), nil); err != nil {
			t.Error(sheet, err)
		}
	}
}

func TestExampleRecords(t *testing.T) {
	raw, err := os.ReadFile("../../examples/records.csv")
	if err != nil {
		t.Fatal(err)
	}
	r := recordRules(set("plotter.lab.test.", "A", 20, "192.0.2.46"))
	r.Records = slices.DeleteFunc(r.Records, func(x Record) bool {
		return x.Name == "child.lab.test." || x.Name == "ns.child.lab.test." || x.Type == "MX"
	})
	list, notes, err := change(t, r, string(raw))
	if err != nil || len(list) != 14 || len(notes) < 5 {
		t.Error(err, len(list), notes)
	}
	// The one in the README.
	if _, err := ReadRecordSheet("action,name,type,ttl,value\nset,www,CNAME,3600,web.example.com\nadd,web,A,,192.0.2.81\ndelete,old,TXT,,\n"); err != nil {
		t.Error(err)
	}
}
