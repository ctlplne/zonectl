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

// maxExport limits an export without its history.
const maxExport = 512 << 20

var errNoExport = errors.New("this is not a configuration export from zonectl")

// readExport reads an export. It passes over the history, which no file here
// needs and which can be larger than the memory of this machine.
func readExport(r io.Reader) (b unpack.Bundle, err error) {
	d := json.NewDecoder(r)
	if open, err := d.Token(); err != nil || open != json.Delim('{') {
		return b, errNoExport
	}
	parts, size := map[string]json.RawMessage{}, 0
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return b, errNoExport
		}
		if name == "History" {
			open, err := d.Token()
			if err == nil && open == nil { // null
				continue
			}
			if err != nil || open != json.Delim('[') {
				return b, errNoExport
			}
			for d.More() {
				var event json.RawMessage
				if d.Decode(&event) != nil {
					return b, errNoExport
				}
			}
			if _, err := d.Token(); err != nil {
				return b, errNoExport
			}
			continue
		}
		var part json.RawMessage
		if d.Decode(&part) != nil {
			return b, errNoExport
		}
		if size += len(part); size > maxExport {
			return b, errors.New("this export is too large")
		}
		parts[name.(string)] = part
	}
	if _, err := d.Token(); err != nil {
		return b, errNoExport
	}
	if _, err := d.Token(); err != io.EOF {
		return b, errNoExport
	}
	raw, err := json.Marshal(parts)
	if err != nil || json.Unmarshal(raw, &b) != nil {
		return b, errNoExport
	}
	return b, nil
}

// unpackTo writes the files of an export into a new private directory. It
// works without a server, so it still works after zonectl is gone.
func unpackTo(from, dir string, w io.Writer) error {
	file, err := os.Open(from)
	if err != nil {
		return err
	}
	defer file.Close()
	b, err := readExport(file)
	if err != nil {
		return err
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
	fmt.Fprintln(w, "Read REVIEW.txt first. It says how to use these files and what they leave out.")
	return nil
}
