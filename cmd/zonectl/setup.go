// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"zonectl/internal/provider"
	"zonectl/internal/stack"
	"zonectl/internal/store"
)

const help = `zonectl local DDI console

Installation
  zonectl schema                  Print SQL for a new, dedicated database
  zonectl upgrade-sql             Print the preview subnet isolation migration
  zonectl update-sql              Print updates for a database from an earlier version
  zonectl stack PROFILE DIRECTORY Write everything for a new DNS and DHCP server that
                                  zonectl manages, with PowerDNS and Kea
  zonectl init PROFILE DIRECTORY  Create a read-only site with private role tokens
  zonectl check CONFIG...         Ask the DNS and DHCP servers once and say what is missing
  zonectl serve CONFIG...         Run one or more sites on 127.0.0.1 port 8771
  zonectl worker CONFIG...        Work beside the servers of remote sites, without a port
  zonectl ready | alive           Check the running program, with or without its database
  zonectl worker-sql CONFIG LOGIN Print SQL for a database login tied to one site

  zonectl windows-script          Print the read-only script for a Windows DNS or DHCP server

  A folder can stand for CONFIG. Each .json file in it is a site. ZONECTL_DB holds
  the database connection, or ZONECTL_DB_FILE names a private file with it.

Leaving
  zonectl unpack EXPORT.json DIRECTORY
                                  Write zone files, a Kea subnet, the plan and NetBox
                                  imports from an export. Needs no server or token

Operator commands use ZONECTL_TOKEN_FILE or --token-stdin before the command.
Use - for an input file to read the body from stdin after any token line.
  metrics | overview | find TERM (every site your token can use)
  sites (set ZONECTL_SITE to an ID when your token serves several)
  identity | inventory | history | changes | export | validation | views
  search TERM | evidence CHANGE_ID | dhcp6 [ADDRESS_OR_PREFIX]
  preview PLAN.csv | refresh PLAN.csv | capacity WORKSHEET.json
  plan [REVISION.json] (address plan from NetBox or a DDI product)
  challenges | challenge FILE.json | unchallenge FILE.json (certificate validation)
  device CHANGE_ID (live check) | cancel FILE.json | bulk FILE.json
  sighting FILE.json (what a probe elsewhere saw)
  restore [ACCEPT.json] (after a database restore, compare and accept)
  windows | freeze FILE.json | unfreeze FILE.json
  schedule FILE.json | unschedule FILE.json
  explain NAME [TYPE] [CLIENT_ADDRESS] (what a client gets for a name, and why)
  tickets (of the connected ticket system)
  domains | register FILE.csv | delegation
  signing | key sign | roll | unsign ID ZONE REASON
  key approve | next | check ID REVISION
  key stop | cancel | abandon ID REVISION REASON
  records [TERM] | record check SHEET.csv | record ask ID REASON SHEET.csv [END]
  record approve | publish | verify ID REVISION | record cancel ID REVISION REASON
  record undo NEW_ID REASON PUBLISHED_ID | record list
  networks [ADDRESS, PREFIX, VLAN OR TEXT] | network sheet | network check SHEET.csv
  network ask ID REASON SHEET.csv | network approve ID REVISION
  network withdraw ID REVISION REASON | renumber NEW_NETWORK (rehearsal only)
  login NAME TOKEN_FILE | logout
  request FILE.json | approve FILE.json | apply FILE.json | observe FILE.json
  retire FILE.json | review FILE.json | withdraw FILE.json | release FILE.json

See README.md and api/openapi.yaml for profile limits, fields and permissions.
`

func setup(args []string) error {
	switch args[0] {
	case "help", "--help", "-h":
		_, err := io.WriteString(os.Stdout, help)
		return err
	case "worker-sql":
		if len(args) != 3 {
			return errors.New("usage: zonectl worker-sql SERVER.json LOGIN")
		}
		s, err := loadServer(args[1])
		if err != nil {
			return err
		}
		sql, err := store.WorkerLogin(s.Provider.Scope, args[2])
		if err != nil {
			return err
		}
		_, err = io.WriteString(os.Stdout, sql)
		return err
	case "windows-script":
		if len(args) != 1 {
			return errors.New("windows-script takes no arguments")
		}
		// Windows PowerShell and Notepad expect the line ends of Windows.
		_, err := io.WriteString(os.Stdout, strings.ReplaceAll(provider.WindowsScript, "\n", "\r\n"))
		return err
	case "schema", "upgrade-sql", "index-sql", "update-sql":
		if len(args) != 1 {
			return errors.New("SQL commands take no arguments")
		}
		sql := store.Schema
		if args[0] == "upgrade-sql" {
			sql = store.SubnetUpgrade
		}
		if args[0] == "update-sql" {
			sql = store.Update
		}
		if args[0] == "index-sql" {
			sql = store.IndexUpgrade
		}
		_, err := io.WriteString(os.Stdout, sql)
		return err
	}
	if len(args) != 3 {
		return fmt.Errorf("usage: zonectl %s PROFILE DIRECTORY", args[0])
	}
	if args[0] == "stack" {
		var profile stack.Profile
		if err := readProfile(args[1], &profile); err != nil {
			return err
		}
		return writeStack(profile, args[2])
	}
	var profile provider.Config
	if err := readProfile(args[1], &profile); err != nil {
		return err
	}
	if err := profile.Validate(); err != nil {
		return err
	}
	return initialize(profile, args[2])
}

func readProfile(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		return fmt.Errorf("invalid profile: %w", cmp.Or(err, errors.New("it holds more than one object")))
	}
	return nil
}

// newUsers makes one token for each role. Only their digests go into the
// configuration.
func newUsers(dir string) ([]User, error) {
	var users []User
	for _, role := range []string{"operator", "requester", "approver", "observer"} {
		token, err := randomHex()
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256([]byte(token))
		users = append(users, User{ID: role, Role: role, Digest: hex.EncodeToString(digest[:])})
		if err := createPrivate(filepath.Join(dir, role+".token"), []byte(token+"\n")); err != nil {
			return nil, err
		}
	}
	return users, nil
}

func randomHex() (string, error) {
	raw := make([]byte, 32)
	_, err := rand.Read(raw)
	return hex.EncodeToString(raw), err
}

// writeStack writes the configuration of a new server with its own DNS and DHCP
// services. The script beside it sets the server up.
func writeStack(profile stack.Profile, dir string) error {
	key, err := randomHex()
	if err != nil {
		return err
	}
	files, sites, run, err := stack.Build(profile, key)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(dir, "tokens"), 0700); err != nil {
		return err
	}
	users, err := newUsers(filepath.Join(dir, "tokens"))
	if err != nil {
		return err
	}
	for _, s := range sites {
		body, err := json.MarshalIndent(Server{Provider: s.Provider, Execution: s.Grant, Delegated: s.Delegated, HoldSeconds: 3600, Users: users, Watch: &Watch{EveryMinutes: 15}}, "", "  ")
		if err != nil {
			return err
		}
		files["etc/zonectl/sites/"+s.Name+".json"] = stack.File{Data: append(body, '\n'), Mode: "0640", User: "root", Group: "zonectl_runtime"}
	}
	var list strings.Builder
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f := files[name]
		fmt.Fprintln(&list, f.Mode, f.User, f.Group, name)
		path := filepath.Join(dir, "files", name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := createPrivate(path, f.Data); err != nil {
			return err
		}
	}
	run["files.list"] = []byte(list.String())
	for name, data := range run {
		if err := createPrivate(filepath.Join(dir, name), data); err != nil {
			return err
		}
	}
	if err := os.Chmod(filepath.Join(dir, "server"), 0700); err != nil {
		return err
	}
	fmt.Println("Wrote " + dir + ". Read README.txt in it, look through the files, and run ./server setup as root on the new server. The folder holds credentials.")
	return nil
}

func initialize(profile provider.Config, dir string) error {
	// Never reuse a directory, even if it appears to be empty. Write the server
	// configuration last so interrupted setup cannot accidentally start a site.
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	users, err := newUsers(dir)
	if err != nil {
		return err
	}
	body, err := json.MarshalIndent(Server{Provider: profile, Users: users}, "", "  ")
	if err != nil {
		return err
	}
	if err = createPrivate(filepath.Join(dir, "server.json"), body); err != nil {
		return err
	}
	fmt.Println("Created a local read-only site. Keep the role token files private.")
	return nil
}
func createPrivate(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
