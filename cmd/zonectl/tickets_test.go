// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"testing"

	"zonectl/internal/store"
)

// Many people see only the ticket. It must not call something finished or gone
// that is not.
func TestTicketsTellWhatStays(t *testing.T) {
	for _, x := range []struct{ kind, body, want string }{
		{"record-cancelled", `{"ID":"rec-1","Answer":"later"}`, "Cancelled by netops. Reason: later"},
		{"record-cancelled", `{"ID":"rec-1","Answer":"later","Stays":["www.lab.test. A","www.lab.test. AAAA"]}`, "Cancelled by netops. These were published already and stay: www.lab.test. A, www.lab.test. AAAA. Reason: later"},
		{"move-withdrawn", `{"Revision":"r"}`, "Withdrawn by netops. The next DNS provider holds none of the copied records any more."},
		{"move-withdrawn", `{"Revision":"r","Stays":["www.lab.test. A"]}`, "Withdrawn by netops. Someone changed these records after the copy, so they stay at the next DNS provider: www.lab.test. A."},
		{"move-staged", `{"Revision":"r"}`, "The approved records are copied. Compare both providers in zonectl before anyone changes the delegation."},
	} {
		if n, ok := noteOf(&history{Site: "bench"}, store.Event{Kind: x.kind, Actor: "netops", Body: []byte(x.body)}); !ok || n.Line != x.want {
			t.Errorf("%s: %q", x.kind, n.Line)
		}
	}
}
