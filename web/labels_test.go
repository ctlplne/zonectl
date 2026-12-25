// SPDX-License-Identifier: BUSL-1.1

package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Two visible fields with one label are ambiguous for a screen reader and for
// anyone who is told which field to fill in.
func TestEveryFieldHasItsOwnLabel(t *testing.T) {
	raw, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	seen := map[string]bool{}
	labels := regexp.MustCompile(`(?s)<label[^>]*>([^<]+)<`).FindAllStringSubmatch(page, -1)
	for _, m := range labels {
		text := strings.TrimSpace(m[1])
		if seen[text] {
			t.Errorf("two fields are labelled %q", text)
		}
		seen[text] = true
	}
	if len(labels) < 15 {
		t.Fatal("the pattern no longer finds the labels", len(labels))
	}
	ids := map[string]bool{}
	for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(page, -1) {
		if ids[m[1]] {
			t.Errorf("two elements have the ID %q", m[1])
		}
		ids[m[1]] = true
	}
}
