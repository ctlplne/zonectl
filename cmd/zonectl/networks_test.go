// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zonectl/internal/ddi"
)

func TestNetworkTeamMembers(t *testing.T) {
	list := []string{"anna#a1b2", "carl", "group:net-berlin"}
	for name, tc := range map[string]struct {
		p    netPerson
		want bool
	}{
		"renamed account":  {netPerson{User{ID: "anna.new#a1b2"}, nil}, true},
		"same first name":  {netPerson{User{ID: "anna#ffff"}, nil}, false},
		"configured token": {netPerson{User{ID: "carl"}, nil}, true},
		"sign-in as carl":  {netPerson{User{ID: "carl#c3d4"}, nil}, false},
		"group":            {netPerson{User{ID: "dora#d4e5"}, []string{"staff", "net-berlin"}}, true},
		"other group":      {netPerson{User{ID: "dora#d4e5"}, []string{"net-berlin-guests"}}, false},
		"token named so":   {netPerson{User{ID: "group:net-berlin"}, nil}, false},
	} {
		if tc.p.in(list) != tc.want {
			t.Error(name)
		}
	}
}

func TestOneSiteLooksAfterTheNetworkPlan(t *testing.T) {
	site := func(tenant, name, prefix, reverse string, id int, plan string) *Server {
		s := testSite(tenant, name, prefix, reverse, id, User{"ops", "operator", digest(tenant + sharedToken)})
		s.Networks = plan
		return s
	}
	east := site("a", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, "main")
	west := site("a", "west", "198.18.32.0/22", "18.198.in-addr.arpa.", 8, "main")
	if _, err := newEstate([]*Server{east, west}); err == nil || !strings.Contains(err.Error(), "both look after the network plan") {
		t.Error(err)
	}
	if _, err := newEstate([]*Server{east, site("b", "east", "192.0.2.0/24", "2.0.192.in-addr.arpa.", 7, "main")}); err != nil {
		t.Error(err)
	}
	for name, ok := range map[string]bool{"main": true, "": true, "Main": false, "a plan": false, "-x": false} {
		if (name == "" || networkPlanName.MatchString(name)) != ok {
			t.Error(name)
		}
	}
}

func TestNetworkCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sheet.csv")
	os.WriteFile(path, []byte("domain,prefix\n"), 0600)
	for args, want := range map[string]string{
		"network check " + path:        `{"Action":"preview","ID":"","Reason":"","Revision":"","Rows":"domain,prefix\n"}`,
		"network ask net-0001 New -":   `{"Action":"propose","ID":"net-0001","Reason":"New","Revision":"","Rows":"from stdin"}`,
		"network approve net-0001 abc": `{"Action":"approve","ID":"net-0001","Reason":"","Revision":"abc","Rows":""}`,
		"network withdraw net-1 abc x": `{"Action":"withdraw","ID":"net-1","Reason":"x","Revision":"abc","Rows":""}`,
		"renumber 198.51.100.0/24":     `{"Target":"198.51.100.0/24"}`,
		"network":                      "",
		"network approve net-0001":     "",
		"network delete x":             "",
		"network check a b":            "",
		"network check " + path + "x":  "",
		"renumber":                     "",
	} {
		raw, err := networkCall(strings.Fields(args), strings.NewReader("from stdin"))
		if string(raw) != want || (err == nil) != (want != "") {
			t.Error(args, string(raw), err)
		}
	}
}

func TestNetworkSheetIsNeverCutShort(t *testing.T) {
	if _, err := networkCall([]string{"network", "check", "-"}, strings.NewReader(strings.Repeat("x", maxSheet+1))); err == nil || !strings.Contains(err.Error(), "larger than zonectl reads at once") {
		t.Error(err)
	}
	if _, err := networkCall([]string{"network", "check", "-"}, strings.NewReader(strings.Repeat("x", maxSheet))); err != nil {
		t.Error(err)
	}
}

func TestPercentOfHosts(t *testing.T) {
	for _, tc := range []struct {
		n    int
		of   string
		want int
	}{{0, "254", 0}, {127, "254", 50}, {254, "254", 100}, {300, "254", 100}, {5, ddi.Hosts("2001:db8::/64"), 0}, {1, "", 0}} {
		if got := percent(tc.n, tc.of); got != tc.want {
			t.Error(tc, got)
		}
	}
}
