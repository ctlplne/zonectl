// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAFolderStandsForItsSites(t *testing.T) {
	dir := t.TempDir()
	if _, err := siteFiles([]string{dir}); err == nil || !strings.Contains(err.Error(), "holds no site configuration") {
		t.Fatal(err)
	}
	for _, name := range []string{"b.json", "a.json", "a.json.old", "notes"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := siteFiles([]string{"single", dir})
	if err != nil || !slices.Equal(got, []string{"single", filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")}) {
		t.Fatal(got, err)
	}
}

type way func(*http.Request) (*http.Response, error)

func (w way) RoundTrip(r *http.Request) (*http.Response, error) { return w(r) }

func TestAliveWithoutADatabase(t *testing.T) {
	answer := way(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteHeader(503)
		return w.Result(), nil
	})
	if err := alive(answer); err != nil {
		t.Fatal("a program that waits for its database counts as dead", err)
	}
	if err := alive(way(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") })); err == nil {
		t.Fatal("nobody answered")
	}
	for problem, want := range map[string]string{"Kea socket unavailable": "control-socket", "Kea refused lease4-get-all: 'lease4-get-all' command not supported.": "libdhcp_lease_cmds.so", "PowerDNS HTTP 401": "api-key", "anything else": ""} {
		if got := hint(problem); want == "" && got != "" || !strings.Contains(got, want) {
			t.Error(problem, got)
		}
	}
}
