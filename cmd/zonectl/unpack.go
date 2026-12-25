// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"zonectl/internal/unpack"
)

const maxExport = 512 << 20

// unpackTo writes the files of an export into a new private directory. It
// works without a server, so it still works after zonectl is gone.
func unpackTo(from, dir string, w io.Writer) error {
	file, err := os.Open(from)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxExport+1))
	if err != nil {
		return err
	}
	var b unpack.Bundle
	if len(raw) > maxExport || json.Unmarshal(raw, &b) != nil {
		return errors.New("this is not a configuration export from zonectl")
	}
	files, err := unpack.Files(b)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(path, files[name], 0600); err != nil {
			return err
		}
		fmt.Fprintln(w, path)
	}
	fmt.Fprintln(w, "Read REVIEW.txt first. It lists what these files leave out.")
	return nil
}
