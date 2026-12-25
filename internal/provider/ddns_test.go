// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"testing"

	"zonectl/internal/ddi"
)

func TestDynamicUpdatePolicy(t *testing.T) {
	for _, tc := range []struct {
		config         string
		known, enabled bool
	}{
		{`{"ddns-send-updates":true,"dhcp-ddns":{"enable-updates":false}}`, true, false},
		{`{"ddns-send-updates":false,"dhcp-ddns":{"enable-updates":true}}`, true, true},
		{`{"ddns-send-updates":true}`, false, false},
		{`{"dhcp-ddns":{"enable-updates":null}}`, false, false},
		{`{"dhcp-ddns":null}`, false, false},
	} {
		var c Config4
		if e := json.Unmarshal([]byte(`{"Dhcp4":`+tc.config+`}`), &c); e != nil {
			t.Fatal(e)
		}
		var d ddi.DHCP
		e := c.updatePolicy(&d)
		if (e == nil) != tc.known || d.DDNS != tc.enabled {
			t.Errorf("policy mismatch for %s", tc.config)
		}
	}
}
