// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestSignedExport(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	public := func(p ed25519.PublicKey) []byte {
		der, e := x509.MarshalPKIXPublicKey(p)
		if e != nil {
			t.Fatal(e)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	trusted := public(pub)
	now := time.Unix(1000, 0).UTC()
	marshal := func(v any) json.RawMessage {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	sc := scope{"demo", "bench", "isolated", "internal", "192.0.2.0/24", "lab.test.", "2.0.192.in-addr.arpa.", 7}
	inventory := marshal(map[string]any{"Scope": sc})
	work := marshal(map[string]any{"Plan": map[string]any{"Scope": sc, "ID": "change-one"}, "Revision": "example", "State": "proposed"})
	original := func() export {
		return export{
			Format: "zonectl.local/v1", Created: now, Inventory: inventory, Ownership: []json.RawMessage{work}, Exceptions: []string{"example"},
			History: []event{
				{3, "net", "refresh", "id1", inventory, now},
				{5, "requester", "proposed", "id2", work, now},
				{9, "net", "export", "id3", marshal(map[string]string{"InventorySHA256": digest(inventory)}), now},
			},
		}
	}
	for _, v := range []any{original(), original().History} {
		data := marshal(v)
		signature := ed25519.Sign(key, data)
		result, e := verify(data, signature, trusted)
		if e != nil || result.Changes != 1 || result.Scope != sc || result.Events != 3 || result.FirstSeq != 3 || result.LastSeq != 9 || result.SHA256 != digest(data) {
			t.Fatal("valid export rejected", e)
		}
		alternate, _, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = verify(data, signature, public(alternate)); e == nil {
			t.Fatal("untrusted key accepted")
		}
		if _, e = verify(data, signature, bytes.Repeat(trusted, 2)); e == nil {
			t.Fatal("ambiguous key accepted")
		}
		if _, e = verify(append(data, '\n'), signature, trusted); e == nil {
			t.Fatal("changed bytes accepted")
		}
	}
	// Programs disagree about a field that stands there twice.
	good := string(marshal(original()))
	for _, twice := range []string{
		strings.Replace(good, `"Seq":3,`, `"Seq":3,"Seq":3,`, 1), strings.Replace(good, `"Tenant":"demo"`, `"Tenant":"demo","tenant":"other"`, 1),
		strings.Replace(good, `"Scope":{`, `"scope":{"Site":"other"},"Scope":{`, 1), strings.Replace(good, `"Revision":"example"`, `"Revision":"example","Extra":{"a":[{"b":1,"b":2}]}`, 1), good + "{}",
	} {
		if twice == good {
			t.Fatal("the example has changed")
		}
		if _, err := verify([]byte(twice), ed25519.Sign(key, []byte(twice)), trusted); err == nil {
			t.Error("accepted", twice[:80])
		}
	}
	if err := once([]byte(`{"Fields":{"Room":"1","room":"2"}}`)); err != nil {
		t.Error("two names that people chose:", err)
	}
	// Even an authentic signature cannot reconcile an inconsistent projection.
	for name, alter := range map[string]func(*export){
		"wrong inventory":   func(x *export) { x.Inventory = bytes.ReplaceAll(inventory, []byte("Scope"), []byte("scope")) },
		"out of order":      func(x *export) { x.History[1].Seq = 2 },
		"duplicate request": func(x *export) { x.History[1].Request = x.History[0].Request },
		"missing change":    func(x *export) { x.Ownership = []json.RawMessage{} },
		"extra change":      func(x *export) { x.Ownership = append(x.Ownership, work) },
		"mixed scopes":      func(x *export) { x.History[0].Body = bytes.ReplaceAll(inventory, []byte("demo"), []byte("other")) },
		"changed ownership": func(x *export) { x.Ownership[0] = bytes.ReplaceAll(work, []byte("proposed"), []byte("approved")) },
		"missing export":    func(x *export) { x.History = x.History[:2] },
	} {
		t.Run(name, func(t *testing.T) {
			x := original()
			alter(&x)
			data := marshal(x)
			if _, err := verify(data, ed25519.Sign(key, data), trusted); err == nil {
				t.Fatal("inconsistent export accepted")
			}
		})
	}
}
