// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestLoadAPIResponses(t *testing.T) {
	const goodSite = `"Prefix":"192.0.2.0/24","Problem":""`
	for path, bodies := range map[string][]string{
		"changes":   {`[]`, `[null]`},
		"windows":   {`{"Now":"2026-12-26T03:40:00Z","Active":null,"Freezes":[],"Schedules":[]}`, `{"Now":"2026-12-26T03:40:00Z"}`},
		"inventory": {`{"Snapshot":{"Scope":{"Prefix":"192.0.2.0/24"},"Plan":[{"Name":"plotter.lab.test."}]}}`, `{"Snapshot":{}}`},
		"search":    {`{"Matches":1,"Entries":[{"Name":"plotter.lab.test."}]}`, `{"Matches":0,"Entries":[]}`},
		"overview":  {`[{` + goodSite + `,"Devices":1}]`, `[{"Prefix":"192.0.2.0/24","Problem":"failed","Devices":1}]`},
		"find":      {`[{` + goodSite + `,"Matches":1,"Entries":[{"Address":"192.0.2.46"}]}]`, `[{` + goodSite + `,"Matches":1,"Entries":[{"Address":"192.0.2.60"}]}]`},
		"metrics":   {`zonectl_site_readable{tenant="demo",site="bench",view="internal"} 1` + "\n", `zonectl_site_readable{tenant="demo",site="bench",view="internal"} 0` + "\n"},
	} {
		t.Run(path, func(t *testing.T) {
			run := func(status int, body string) error {
				return checkResponse(path, &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))})
			}
			if err := run(200, bodies[0]); err != nil {
				t.Fatal(err)
			}
			if run(503, bodies[0]) == nil {
				t.Error("accepted unavailable response")
			}
			for _, bad := range []string{bodies[1], "", "null", "<html>error</html>", `{"error":"not available"}`, bodies[0] + "\n" + bodies[0]} {
				if run(200, bad) == nil {
					t.Errorf("counted invalid HTTP 200 as a success: %q", bad)
				}
			}
		})
	}
}
