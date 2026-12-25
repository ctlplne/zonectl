// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

func TestDecisionInput(t *testing.T) {
	rev := strings.Repeat("a", 64)
	valid := `{"ID":"test-001","Revision":"` + rev + `"}`
	read := func(raw string, retire bool) bool {
		var d decision
		var reason *string
		if retire {
			reason = new(string)
		}
		return readDecision(strings.NewReader(raw), &d.ID, &d.Revision, reason)
	}
	if !read(" "+valid+"\n", false) {
		t.Fatal("valid revision rejected")
	}
	retirement := strings.TrimSuffix(valid, "}") + `,"Reason":"Remove device"}`
	if !read(retirement, true) || read(retirement, false) || read(valid, true) || read(strings.Replace(retirement, "Remove device", "", 1), true) {
		t.Fatal("retirement reason accepted for wrong action")
	}
	for i, raw := range []string{valid + valid, valid + " null", valid + "\x00", valid + " [", valid + strings.Repeat(" ", 1<<20),
		strings.Replace(valid, "ID", "id", 1), strings.Replace(valid, "ID", "Extra", 1),
		strings.Replace(valid, "test-001", "bad", 1), strings.Replace(valid, rev, "short", 1),
		strings.Replace(valid, rev, strings.ToUpper(rev), 1), strings.Replace(valid, `"ID":`, `"ID":"other-01","ID":`, 1),
		strings.Replace(valid, `"ID":`, `"\u0049D":"other-01","ID":`, 1),
		strings.Replace(valid, `"test-001"`, `null`, 1), `{}`, `null`, `[]`, `{"ID":"test-001"}`, `{"ID":1}`} {
		if read(raw, false) {
			t.Errorf("accepted invalid input %d", i)
		}
	}
}

func TestProposalInput(t *testing.T) {
	const good = `{"Request":{"Owner":"Facilities","Device":"02:00:00:00:00:07","RetireOn":"2030-01-01","Name":"printer-07.lab.test","Reason":"New"},"ID":"test-001"}`
	var p proposal
	if !readProposal(strings.NewReader(good), &p.ID, &p.Request) || p.ID != "test-001" || p.Request.Owner != "Facilities" {
		t.Fatal("proposal")
	}
	for _, raw := range []string{strings.Replace(good, `"Owner":`, `"Owner":"prior","Owner":`, 1), strings.Replace(good, `"Owner":`, `"Customer":`, 1),
		strings.Replace(good, `"Owner":"Facilities",`, "", 1), strings.Replace(good, "New", "\xff", 1), good + "+"} {
		if readProposal(strings.NewReader(raw), &p.ID, &p.Request) {
			t.Fatal("ambiguous request")
		}
	}
}

func TestClientInput(t *testing.T) {
	c := ddi.ClientReport{ID: "test-001", Revision: strings.Repeat("9", 64), Device: "02:00:00:00:00:07",
		Address: "192.0.2.50", DNS: "192.0.2.10", Domain: "lab.test", Forward: "192.0.2.50", Reverse: "printer-07.lab.test.", Location: "bench/internal",
		Bound: 1234, Renewed: 1235, Queried: 1236, Lifetime: 30}
	data, e := json.Marshal(c)
	var out ddi.ClientReport
	if e != nil || !readReport(strings.NewReader(string(data)), &out) || out != c {
		t.Fatal("client report")
	}
	for _, value := range []string{"1.1", "null", `"1234"`, "9223372036854775808", "true", "[]"} {
		raw := strings.Replace(string(data), "1234", value, 1)
		if readReport(strings.NewReader(raw), &out) {
			t.Errorf("accepted %s as timestamp", value)
		}
	}
}
