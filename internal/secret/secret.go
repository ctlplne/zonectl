// SPDX-License-Identifier: BUSL-1.1

// Package secret reads credentials from protected files. zonectl stores only
// the path. Files are read at each use, so a replaced file works at once.
package secret

import (
	"errors"
	"io"
	"os"
	"runtime"
)

const limit = 64 << 10

// Exposed means that a file exists and people other than its owner and group
// can read it, or people other than its owner can change it.
type Exposed struct{ Path string }

func (e Exposed) Error() string {
	return e.Path + " is open to other users of this machine. Restrict it, for example with chmod 600, and replace the credential if others may have read it"
}

// Read returns the content of a protected file. A mounted Kubernetes Secret or
// a systemd credential works as well.
func Read(path string) ([]byte, error) { return read(path, 0o027) }

// ReadSettings reads a file that holds no credential but decides who may do
// what. Others may read it and must not change it.
func ReadSettings(path string) ([]byte, error) { return read(path, 0o022) }

func read(path string, forbidden os.FileMode) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read the configured file")
	}
	defer f.Close()
	// Check the open file, so nobody can swap it in between.
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("cannot read the configured file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&forbidden != 0 {
		return nil, Exposed{path}
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("cannot read the configured file")
	}
	return raw, nil
}

// Check refuses exposed files before anything relies on them. A missing file is
// no problem here, because its source is then reported as unavailable.
func Check(paths ...string) error {
	for _, p := range paths {
		if p == "" {
			continue
		}
		var exposed Exposed
		if _, err := Read(p); errors.As(err, &exposed) {
			return exposed
		}
	}
	return nil
}

// Reason keeps the difference between a missing and an exposed file visible to
// people who may not see its path.
func Reason(err error, missing string) error {
	if errors.As(err, new(Exposed)) {
		return errors.New("a credential file is open to other users of this machine and was not used")
	}
	return errors.New(missing)
}
