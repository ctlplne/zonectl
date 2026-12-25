// SPDX-License-Identifier: BUSL-1.1

// Command zoneproof checks a detached signature and reconciles a portable
// history without requiring the management API, database, or provider access.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"
)

type scope struct {
	Tenant, Site, Domain, View, Prefix, Zone, Reverse string
	SubnetID                                          int
}
type event struct {
	Seq                  int64
	Actor, Kind, Request string
	Body                 json.RawMessage
	Occurred             time.Time
}
type export struct {
	Format     string
	Created    time.Time
	Inventory  json.RawMessage
	Ownership  []json.RawMessage
	History    []event
	Exceptions []string
}
type summary struct {
	Format            string
	Scope             scope
	FirstSeq, LastSeq int64
	Events, Changes   int
	SHA256            string
}

func digest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func verify(data, sig, key []byte) (summary, error) {
	block, rest := pem.Decode(key)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) > 0 || len(block.Headers) != 0 || !bytes.HasPrefix(bytes.TrimSpace(key), []byte("-----BEGIN PUBLIC KEY-----")) {
		return summary{}, errors.New("expected a single PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || len(pub) != ed25519.PublicKeySize {
		return summary{}, errors.New("expected an Ed25519 public key")
	}
	if !ed25519.Verify(pub, data, sig) {
		return summary{}, errors.New("signature does not match this file and trusted key")
	}
	checked, err := inspect(bytes.TrimSpace(data))
	if err != nil {
		return summary{}, err
	}
	checked.SHA256 = digest(data)
	return checked, nil
}

// fields are the names that this program reads, in lower case.
var fields = strings.Fields("format created inventory ownership history exceptions seq actor kind request body occurred scope plan state revision inventorysha256 readback snapshot id tenant site domain view prefix zone reverse subnetid")

// once refuses a document that names a field twice in one object. Programs
// disagree about which of the two counts. This one also takes a known field in
// another letter case. All other names are data, and people can choose them.
func once(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func() error
	value = func() error {
		t, err := d.Token()
		open, nested := t.(json.Delim)
		if err != nil || !nested {
			return err
		}
		seen := map[string]bool{}
		for d.More() {
			if open == '{' {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name := key.(string)
				if low := strings.ToLower(name); slices.Contains(fields, low) {
					name = low
				}
				if seen[name] {
					return errors.New("the file names a field twice in one object")
				}
				seen[name] = true
			}
			if err := value(); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("the file goes on after its end")
	}
	return nil
}

func inspect(data []byte) (summary, error) {
	var x export
	var result summary
	if err := once(data); err != nil {
		return result, err
	}
	bundle := len(data) > 0 && data[0] == '{'
	if bundle {
		if json.Unmarshal(data, &x) != nil || x.Format != "zonectl.local/v1" || x.Created.IsZero() || len(x.Exceptions) == 0 || x.Ownership == nil {
			return result, errors.New("invalid configuration export")
		}
		var inv struct{ Scope scope }
		if json.Unmarshal(x.Inventory, &inv) != nil {
			return result, errors.New("invalid inventory")
		}
		result.Format = x.Format
		result.Scope = inv.Scope
	} else {
		if json.Unmarshal(data, &x.History) != nil {
			return result, errors.New("invalid history export")
		}
		result.Format = "history"
	}
	if len(x.History) == 0 {
		return result, errors.New("no events to verify")
	}
	result.FirstSeq = x.History[0].Seq
	result.Events = len(x.History)
	seen := map[string]bool{}
	latest := map[string]any{}
	for i, e := range x.History {
		if e.Seq <= result.LastSeq || e.Actor == "" || e.Kind == "" || e.Request == "" || seen[e.Request] || e.Occurred.IsZero() {
			return result, fmt.Errorf("invalid sequence or event identity at entry %d", i+1)
		}
		seen[e.Request] = true
		result.LastSeq = e.Seq
		var body struct {
			Scope                            *scope
			Plan                             json.RawMessage
			State, Revision, InventorySHA256 string
			Readback, Snapshot               *struct{ Scope *scope }
		}
		if len(e.Body) == 0 || e.Body[0] != '{' || json.Unmarshal(e.Body, &body) != nil {
			return result, fmt.Errorf("invalid event body at entry %d", i+1)
		}
		if e.Kind == "refresh" {
			if body.Scope == nil {
				return result, errors.New("refresh missing scope")
			}
			if !bundle && result.Scope == (scope{}) {
				result.Scope = *body.Scope
			}
		}
		if body.Scope != nil && *body.Scope != result.Scope {
			return result, errors.New("inventory changed scope")
		}
		for _, s := range []*struct{ Scope *scope }{body.Snapshot, body.Readback} {
			if s != nil && (s.Scope == nil || *s.Scope != result.Scope) {
				return result, errors.New("observation changed scope")
			}
		}
		if body.State != "" {
			var plan struct {
				Scope scope
				ID    string
			}
			if json.Unmarshal(body.Plan, &plan) != nil || plan.Scope != result.Scope || plan.ID == "" || body.State != e.Kind || body.Revision == "" {
				return result, errors.New("invalid change projection")
			}
			obj, err := object(e.Body)
			if err != nil {
				return result, err
			}
			latest[plan.ID] = obj
		}
		if bundle && i == len(x.History)-1 {
			encoded, err := json.Marshal(x.Inventory)
			if err != nil || e.Kind != "export" || body.InventorySHA256 != digest(encoded) {
				return result, errors.New("final export event does not match the inventory")
			}
		}
	}
	s := result.Scope
	if s.Tenant == "" || s.Site == "" || s.Domain == "" || s.View == "" || s.Prefix == "" || s.Zone == "" || s.Reverse == "" || s.SubnetID <= 0 {
		return result, errors.New("missing scope")
	}
	result.Changes = len(latest)
	if bundle {
		for _, raw := range x.Ownership {
			var w struct{ Plan struct{ ID string } }
			obj, err := object(raw)
			if err != nil || json.Unmarshal(raw, &w) != nil || w.Plan.ID == "" || !reflect.DeepEqual(obj, latest[w.Plan.ID]) {
				return result, errors.New("ownership differs from latest event")
			}
			delete(latest, w.Plan.ID)
		}
		if len(latest) > 0 {
			return result, errors.New("missing change in ownership")
		}
	}
	return result, nil
}

func object(data []byte) (map[string]any, error) {
	var out map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if d.Decode(&out) != nil || out == nil {
		return nil, errors.New("invalid change body")
	}
	return out, nil
}

func run(args []string, out io.Writer) error {
	if len(args) != 3 {
		return errors.New("usage: zoneproof TRUSTED-PUBLIC.pem SIGNATURE FILE.json")
	}
	key, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	data, err := os.ReadFile(args[2])
	if err != nil {
		return err
	}
	result, err := verify(data, sig, key)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
