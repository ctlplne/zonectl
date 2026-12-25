// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"strings"
	"testing"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
)

func TestCheckNamesWhatIsMissing(t *testing.T) {
	b := newBench(t)
	look := func() (string, int) {
		var out strings.Builder
		failed := b.check(t.Context(), &out)
		return out.String(), failed
	}
	text, failed := look()
	if failed != 0 || strings.Count(text, "  ok ") != 8 || !strings.Contains(text, "Route 53 lab.test., 2 record sets") || !strings.Contains(text, "Kea subnet, 1 pools and 0 reservations") || strings.Contains(text, "only reads") {
		t.Fatal(failed, text)
	}
	b.mu.Lock()
	b.keaNo = "lease4-get-all"
	b.mu.Unlock()
	b.dnsDown.Store(true)
	if text, failed = look(); failed != 5 || !strings.Contains(text, "FAILED  Kea leases: Kea refused lease4-get-all") || strings.Count(text, "No usable DNS response") != 4 {
		t.Fatal(failed, text)
	}
	b.dnsDown.Store(false)
	b.Provider.Socket, b.Delegated, b.Execution = "/nonexistent", ddi.Range{}, provider.Grant{}
	if text, failed = look(); failed != 2 || strings.Count(text, "this user may write to the socket") != 2 || !strings.Contains(text, "only reads here") {
		t.Fatal(failed, text)
	}
}
