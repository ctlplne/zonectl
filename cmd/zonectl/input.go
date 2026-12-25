// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"unicode/utf8"

	"zonectl/internal/ddi"
)

var validRevision = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Each mutating action accepts exactly one object. The small request shapes
// contain only required strings, integers and nested objects, and optional lists. Match decoded
// keys exactly once, including when they use JSON escapes.
type fields map[string]any

func readInput(r io.Reader, want fields) bool {
	raw, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !object(d, want) {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}

func object(d *json.Decoder, want fields) bool {
	if first, e := d.Token(); e != nil || first != json.Delim('{') {
		return false
	}
	for d.More() {
		name, e := d.Token()
		key, ok := name.(string)
		if e != nil || !ok {
			return false
		}
		field := want[key]
		delete(want, key)
		switch target := field.(type) {
		case fields:
			if !object(d, target) {
				return false
			}
		case *string:
			token, e := d.Token()
			v, ok := token.(string)
			if e != nil || !ok {
				return false
			}
			*target = v
		case *int64:
			token, e := d.Token()
			number, ok := token.(json.Number)
			if e != nil || !ok {
				return false
			}
			value, e := number.Int64()
			if e != nil {
				return false
			}
			*target = value
		case *[]string:
			if first, e := d.Token(); e != nil || first != json.Delim('[') {
				return false
			}
			for d.More() {
				token, e := d.Token()
				v, ok := token.(string)
				if e != nil || !ok || len(*target) == 100 {
					return false
				}
				*target = append(*target, v)
			}
			if _, e := d.Token(); e != nil {
				return false
			}
		default:
			return false
		}
	}
	for key, field := range want {
		if _, list := field.(*[]string); list {
			delete(want, key) // Only lists may be left out.
		}
	}
	end, e := d.Token()
	return e == nil && end == json.Delim('}') && len(want) == 0
}

func readProposal(r io.Reader, id *string, q *ddi.Request) bool {
	return readInput(r, fields{"ID": id, "Request": fields{
		"Name": &q.Name, "Device": &q.Device, "Owner": &q.Owner, "Reason": &q.Reason, "RetireOn": &q.RetireOn,
	}}) && validID.MatchString(*id)
}

type decision struct{ ID, Revision string }

func readDecision(r io.Reader, id, revision, reason *string) bool {
	want := fields{"ID": id, "Revision": revision}
	if reason != nil {
		want["Reason"] = reason
	}
	return readInput(r, want) && validID.MatchString(*id) && validRevision.MatchString(*revision) && (reason == nil || *reason != "")
}

func readReport(r io.Reader, c *ddi.ClientReport) bool {
	return readInput(r, fields{
		"ID": &c.ID, "Revision": &c.Revision, "Device": &c.Device, "Address": &c.Address, "DNS": &c.DNS,
		"Domain": &c.Domain, "Forward": &c.Forward, "Reverse": &c.Reverse, "Location": &c.Location,
		"Bound": &c.Bound, "Renewed": &c.Renewed, "Queried": &c.Queried, "Lifetime": &c.Lifetime,
	}) && validID.MatchString(c.ID) && validRevision.MatchString(c.Revision)
}
