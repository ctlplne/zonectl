// SPDX-License-Identifier: BUSL-1.1

package secret

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyProtectedFilesAreRead(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	if err := os.WriteFile(file, []byte("synthetic-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link") // Kubernetes mounts Secrets as links.
	os.Symlink(file, link)
	for mode, ok := range map[os.FileMode][2]bool{0o400: {true, true}, 0o600: {true, true}, 0o440: {true, true}, 0o640: {true, true}, 0o644: {false, true}, 0o604: {false, true}, 0o620: {false, false}, 0o666: {false, false}, 0o601: {false, true}} {
		os.Chmod(file, mode)
		for _, p := range []string{file, link} {
			raw, err := Read(p)
			var exposed Exposed
			if (err == nil) != ok[0] || err != nil && (!errors.As(err, &exposed) || strings.Contains(err.Error(), "synthetic")) || err == nil && string(raw) != "synthetic-value" {
				t.Errorf("%o %s %v", mode, p, err)
			}
			if (Check(p) == nil) != ok[0] {
				t.Errorf("%o check", mode)
			}
			if _, err = ReadSettings(p); (err == nil) != ok[1] {
				t.Errorf("%o settings %v", mode, err)
			}
		}
	}
	os.Chmod(file, 0o644)
	_, err := Read(file)
	if text := Reason(err, "missing key").Error(); !strings.Contains(text, "open to other users") || strings.Contains(text, dir) {
		t.Fatal(text)
	}
	if _, err = Read(filepath.Join(dir, "missing")); Reason(err, "missing key").Error() != "missing key" {
		t.Fatal(err)
	}
	os.Chmod(file, 0o600)
	if err := Check("", file, filepath.Join(dir, "missing")); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "dir")
	os.Mkdir(pipe, 0o700)
	if _, err := Read(pipe); err == nil {
		t.Fatal("read a directory")
	}
	os.WriteFile(file, make([]byte, limit+1), 0o600)
	if _, err := Read(file); err == nil {
		t.Fatal("read an oversized file")
	}
}
