// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStackCommand(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "office")
	args := []string{"stack", "../../examples/stack.json", dir}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	if run(args) == nil {
		t.Fatal("wrote into a folder that was there")
	}
	// The script installs what the list names, so both must agree.
	raw, err := os.ReadFile(filepath.Join(dir, "files.list"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 || listed[f[3]] {
			t.Fatal("unusable line", line)
		}
		listed[f[3]] = true
	}
	root := filepath.Join(dir, "files")
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, _ := filepath.Rel(root, path)
		if info, e := d.Info(); e != nil || info.Mode().Perm() != 0600 || !listed[name] {
			t.Error("not listed, or not private:", name)
		}
		delete(listed, name)
		return nil
	}); err != nil || len(listed) > 0 {
		t.Fatal("listed but missing", listed, err)
	}
	servers, err := loadServers([]string{filepath.Join(root, "etc/zonectl/sites")}, false)
	if err != nil || len(servers) != 2 {
		t.Fatal(err)
	}
	for _, s := range servers {
		if s.Watch == nil || !s.Execution.Exclusive || len(s.Users) != 4 {
			t.Error("not ready for changes", s.Provider.Scope.Site)
		}
	}
	for _, role := range []string{"operator", "requester", "approver", "observer"} {
		token, err := os.ReadFile(filepath.Join(dir, "tokens", role+".token"))
		if err != nil {
			t.Fatal(err)
		}
		// One token works at both sites of the server.
		for _, s := range servers {
			found := false
			for _, u := range s.Users {
				found = found || u.Role == role && u.Digest == digest(strings.TrimSpace(string(token)))
			}
			if !found {
				t.Error("no", role, "at", s.Provider.Scope.Site)
			}
		}
	}
	if err := run([]string{"stack", "../../examples/site.json", filepath.Join(t.TempDir(), "x")}); err == nil || !strings.Contains(err.Error(), "invalid profile") {
		t.Error("took the profile of an existing site", err)
	}
}
