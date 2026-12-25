// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"zonectl/internal/store"
)

// The cached work list depends on this: each state a change can enter must be
// one of the event kinds that WorkSeq watches.
func TestEveryWorkStateIsWatched(t *testing.T) {
	found := map[string]string{}
	for _, file := range []string{"apply.go", "retire.go", "cancel.go", "changes.go", "observe.go", "../../internal/store/work.go"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?:next = |Transition\([^"\n]*|state='|State = |rev, |Work\{[^"\n]*)"?([a-zA-Z-]+)['"]`).FindAllStringSubmatch(string(raw), -1) {
			found[m[1]] = file
		}
	}
	for state, file := range found {
		if !slices.Contains(store.WorkStates, state) {
			t.Errorf("%s moves a change to %q, which the cache does not watch", file, state)
		}
	}
	for _, state := range store.WorkStates {
		if _, ok := found[state]; !ok {
			t.Errorf("no code moves a change to %q. Did the pattern stop matching?", state)
		}
	}
}
