// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"os"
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
