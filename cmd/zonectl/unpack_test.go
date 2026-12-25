// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

// The history can stand anywhere in an export, and a file that is cut off or goes
// on after its end is none.
func TestReadExportPassesOverTheHistory(t *testing.T) {
	const event = `{"Seq":1,"Body":{"History":[1,2],"Text":"]}"}}`
	for text, ok := range map[string]bool{
		`{"History":[` + event + `,` + event + `],"Format":"zonectl.local/v1","Exceptions":["a"]}` + "\n": true,
		`{"Format":"zonectl.local/v1","Exceptions":["a"],"History":[]}`:                                   true,
		`{"Format":"zonectl.local/v1","History":null,"Exceptions":["a"],"Later":{"x":1}}`:                 true,
		`{"Format":"zonectl.local/v1","Exceptions":["a"],"History":[` + event:                             false,
		`{"Format":"zonectl.local/v1","Exceptions":["a"],"History":[` + event + `]`:                       false,
		`{"Format":"zonectl.local/v1","Exceptions":["a"],"History":{}}`:                                   false,
		`{"Format":"zonectl.local/v1","Exceptions":["a"]}{}`:                                              false,
		`{"Format":"zonectl.local/v1","Exceptions":[}`:                                                    false,
		`[` + event + `]`: false,
		``:                false,
	} {
		b, err := readExport(strings.NewReader(text))
		if (err == nil) != ok || ok && (b.Format != "zonectl.local/v1" || len(b.Exceptions) != 1) {
			t.Errorf("%s: %+v %v", text, b, err)
		}
	}
}

func TestUnpackWritesPrivateFilesOnce(t *testing.T) {
	soa := "ns.lab.test. hostmaster.lab.test. 1 3600 600 86400 20"
	scope := ddi.Scope{Tenant: "t", Site: "bench", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	b := Bundle{Format: "zonectl.local/v1", Inventory: ddi.Snapshot{Scope: scope, Network: ddi.DHCP{Prefix: scope.Prefix},
		Records: []ddi.Record{{Zone: scope.Zone, Name: scope.Zone, Type: "SOA", TTL: 60, Values: []string{soa}}, {Zone: scope.Reverse, Name: scope.Reverse, Type: "SOA", TTL: 60, Values: []string{soa}}}}}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	from, dir := filepath.Join(base, "export.json"), filepath.Join(base, "out")
	if err := os.WriteFile(from, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	if err := unpackTo(from, dir, &said); err != nil || !strings.Contains(said.String(), "Read REVIEW.txt first") {
		t.Fatal(err, said.String())
	}
	n := 0
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().Perm()&0077 != 0 {
			t.Error("others can read", path)
		}
		n++
		return err
	})
	if err != nil || n < 10 {
		t.Fatal(n, err)
	}
	if unpackTo(from, dir, &said) == nil {
		t.Fatal("wrote into an existing directory")
	}
	if err := os.WriteFile(from, []byte(`{"Format":"other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if unpackTo(from, filepath.Join(base, "none"), &said) == nil {
		t.Fatal("accepted another file")
	}
	if _, err := os.Stat(filepath.Join(base, "none")); err == nil {
		t.Fatal("left a directory after a refusal")
	}
	if run([]string{"unpack", from}) == nil {
		t.Fatal("accepted missing arguments")
	}
}
