// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"zonectl/internal/provider"
)

// Whoever copies the examples of the guide must get a site that starts.
func TestTheGuideShowsAWorkingGrant(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	block := ""
	for _, m := range regexp.MustCompile("(?s)```json\n(.*?)```").FindAllStringSubmatch(string(raw), -1) {
		if strings.Contains(m[1], `"Execution"`) && strings.Contains(m[1], `"Delegated"`) {
			block = m[1]
		}
	}
	if block == "" {
		t.Fatal("README.md no longer shows a grant")
	}
	var s Server
	profile, err := os.ReadFile("../../examples/site.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(profile, &s.Provider); err != nil {
		t.Fatal(err)
	}
	d := json.NewDecoder(strings.NewReader("{" + block + "}"))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		t.Fatal(err)
	}
	if s.Execution == (provider.Grant{}) || s.HoldSeconds < 1 {
		t.Fatalf("%+v", s.Execution)
	}
	if err := s.Provider.Manage(s.Execution); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Delegated.Addresses(s.Provider.Scope, []string{"192.0.2.100 - 192.0.2.149"}); err != nil {
		t.Fatal(err)
	}
}
