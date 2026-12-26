// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"zonectl/internal/ddi"
)

func forward(name string, before, after *ddi.SetState) ddi.SetChange {
	return ddi.SetChange{Zone: ddi.AccessName, Name: name, Type: ddi.ForwardType, Before: before, After: after}
}

// resolverSite is a site that may change the forwarding of its resolver.
func resolverSite(t *testing.T, api *recursor) Config {
	web := httptest.NewServer(api)
	t.Cleanup(web.Close)
	c := newCloud(t, "route53", false).site
	c.Access = &ResolverAPI{API: strings.TrimPrefix(web.URL, "http://"), KeyFile: keep(t, "key", "synthetic"), Forwarding: true}
	return c
}

func forwards(t *testing.T, c Config) map[string]string {
	t.Helper()
	list, err := c.Access.forwards(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range list {
		out[r.Name] = strings.Join(r.Values, " + ")
	}
	return out
}

func TestForwardingSteps(t *testing.T) {
	api := &recursor{}
	c := resolverSite(t, api)
	if !c.WritesRecord(ddi.ForwardType) {
		t.Fatal("no permission")
	}
	a, b := was(0, "resolver 198.51.100.7:53"), was(0, "authority 198.51.100.8:5353", "authority [2001:db8::8]:53")
	for _, s := range []ddi.SetChange{forward("corp.example.", nil, a), forward("corp.example.", a, b), forward("corp.example.", b, nil), forward(".", nil, a), forward(".", a, nil), forward("_tcp.x.example.", nil, b), forward("0/25.3.0.192.in-addr.arpa.", nil, a),
		// The resolver answers for private addresses itself until it gets servers.
		forward("10.in-addr.arpa.", nil, a), forward("10.in-addr.arpa.", a, nil)} {
		if err := c.ChangeSets(t.Context(), []ddi.SetChange{s}); err != nil {
			t.Fatal(s, err)
		}
		if got := compare(s, must(c.Access.forwards(t.Context())), nil); got.State != "new" {
			t.Fatal(s, got)
		}
	}
	if got := forwards(t, c); len(got) != 3 || got["_tcp.x.example."] != "authority 198.51.100.8:5353 + authority [2001:db8::8]:53" || got["lab.test."] != "authority 192.0.2.10:5300" {
		t.Fatal(got)
	}
	// What is there already, or is not as the approver saw it, stays.
	for _, s := range []ddi.SetChange{forward("lab.test.", nil, a), forward("_tcp.x.example.", a, nil), forward("gone.example.", a, nil)} {
		if err := c.ChangeSets(t.Context(), []ddi.SetChange{s}); !errors.Is(err, ErrPrerequisite) {
			t.Error(s, err)
		}
	}
	var no Refusal
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{forward("own.test.", nil, a)}); !errors.As(err, &no) || !strings.Contains(no.Reason, "holds the zone own.test. itself") {
		t.Error(err)
	}
	// An answer that got lost is found by looking again.
	api.lose = true
	lost := forward("lost.example.", nil, b)
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{lost}); err == nil || errors.As(err, &no) {
		t.Error("a lost answer counts as clear", err)
	}
	if got := compare(lost, must(c.Access.forwards(t.Context())), nil); got.State != "new" {
		t.Error(got)
	}
	if n, err := c.Access.Forget(t.Context(), "corp.example."); err != nil || n != 3 || api.flushed[0] != "subtree=true&domain=corp.example." {
		t.Error(n, err, api.flushed)
	}
	c.Access.Forwarding = false
	if c.WritesRecord(ddi.ForwardType) || c.ChangeSets(t.Context(), []ddi.SetChange{forward("x.example.", nil, a)}) == nil {
		t.Error("changed the forwarding without permission")
	}
}

func must(list []ddi.Record, err error) []ddi.Record {
	if err != nil {
		panic(err)
	}
	return list
}

// A Recursor that cannot load what the interface wrote would not start again, so
// nothing of a refused change may stay there.
// The first servers that look further arrive in two steps. If the second one fails,
// the resolver asks them as if they held the zone. Repeating the step finishes it.
func TestForwardingThatStopsHalfway(t *testing.T) {
	for name, stop := range map[string]func(*recursor){"the second step fails": func(r *recursor) { r.down = "PUT" }, "the answer to the first is lost": func(r *recursor) { r.lose = true }} {
		api := &recursor{}
		c := resolverSite(t, api)
		step := []ddi.SetChange{forward(".", nil, was(0, "resolver 198.51.100.7:53"))}
		forwards(t, c)
		stop(api)
		var no Refusal
		if err := c.ChangeSets(t.Context(), step); err == nil || errors.As(err, &no) {
			t.Fatal(name, err)
		}
		if got := forwards(t, c)["."]; got != "authority 198.51.100.7:53" {
			t.Fatal(name, "leaves another state than expected:", got)
		}
		api.mu.Lock()
		api.down = ""
		api.mu.Unlock()
		if err := c.ChangeSets(t.Context(), step); err != nil || forwards(t, c)["."] != "resolver 198.51.100.7:53" {
			t.Fatal(name, err, forwards(t, c))
		}
	}
}

func TestWhereAResolverAnswers(t *testing.T) {
	api := &recursor{}
	c := resolverSite(t, api)
	c.Resolver, c.Authority = "192.0.2.10:53", "192.0.2.10:5300"
	for name, x := range map[string]struct {
		config map[string]string
		want   []string
	}{
		"unknown":    {nil, []string{"192.0.2.10:53", "127.0.0.1:53", "[::1]:53"}},
		"some":       {map[string]string{"local-address": "192.0.2.10, 127.0.0.1,2001:db8:7::10 [2001:db8::9]:5353", "local-port": "53"}, []string{"192.0.2.10:53", "127.0.0.1:53", "[2001:db8:7::10]:53", "[2001:db8::9]:5353"}},
		"everywhere": {map[string]string{"local-address": "0.0.0.0", "local-port": "5353"}, []string{"192.0.2.10:53", "127.0.0.1:5353", "[::1]:5353", "192.0.2.10:5353"}},
	} {
		api.mu.Lock()
		api.config = x.config
		api.mu.Unlock()
		if got := c.Settings(t.Context()).Listens; !slices.Equal(got, x.want) {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
	// The zones can have their server on another machine, with the same port.
	c.Authority = "192.0.2.11:53"
	if got := c.Settings(t.Context()).Listens; slices.Contains(got, "192.0.2.11:53") || slices.Contains(got, "192.0.2.11:5353") {
		t.Error("the server of another machine counts as the resolver", got)
	}
}

func TestForwardingThatDoesNotLoad(t *testing.T) {
	a, b := was(0, "resolver 198.51.100.7:53"), was(0, "authority 198.51.100.8:53")
	api := &recursor{lines: map[bool]bool{false: true}}
	c := resolverSite(t, api)
	var no Refusal
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{forward("corp.example.", nil, a)}); !errors.As(err, &no) || !strings.Contains(no.Reason, "needs the lines forward-zones= and forward-zones-recurse=") || strings.Contains(no.Reason, "file") {
		t.Fatal(err)
	}
	if len(api.files) != 0 || len(forwards(t, c)) != 1 {
		t.Fatal("something stayed", api.files)
	}
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{forward("corp.example.", nil, b)}); err != nil {
		t.Fatal(err)
	}
	if err := c.ChangeSets(t.Context(), []ddi.SetChange{forward("corp.example.", b, a)}); !errors.As(err, &no) || forwards(t, c)["corp.example."] != "authority 198.51.100.8:53" || api.files["corp.example."].Recurse {
		t.Fatal(err, api.files)
	}
	// Without both lines the first file stays. The answer says where, and the same
	// step works once the lines are there.
	api = &recursor{lines: map[bool]bool{}}
	c = resolverSite(t, api)
	step := []ddi.SetChange{forward("corp.example.", nil, a)}
	if err := c.ChangeSets(t.Context(), step); !errors.As(err, &no) || !strings.Contains(no.Reason, "the file zone-corp.example..conf in its api-config-dir keeps it from starting") {
		t.Fatal(err)
	}
	api.mu.Lock()
	maps.Copy(api.lines, map[bool]bool{true: true, false: true})
	api.mu.Unlock()
	// The next change loads the file that stayed, so the zone can be there already.
	if err := c.ChangeSets(t.Context(), step); err != nil || forwards(t, c)["corp.example."] != "resolver 198.51.100.7:53" {
		t.Fatal(err, forwards(t, c))
	}
}

// Kea lists the general times in every subnet again, with limits that allow only
// this one value, and fills in what a client leaves out.
const settingsKea = `{"Dhcp4":{"dhcp-ddns":{"enable-updates":false},"valid-lifetime":4000,"renew-timer":1000,"rebind-timer":2000,
 "option-data":[{"name":"domain-name-servers","code":6,"space":"dhcp4","csv-format":true,"always-send":false,"data":"192.0.2.10,192.0.2.11"},{"name":"ntp-servers","space":"dhcp4","data":"192.0.2.5","client-classes":["lab"]}],
 "shared-networks":[{"name":"floor","valid-lifetime":3000,"renew-timer":1000,"option-data":[{"name":"domain-name","space":"dhcp4","data":"floor.test"}],"subnet4":[
  {"id":7,"subnet":"192.0.2.0/24","valid-lifetime":3000,"min-valid-lifetime":3000,"max-valid-lifetime":3000,"renew-timer":500,"rebind-timer":2000,
   "pools":[{"pool":"192.0.2.100-192.0.2.120","option-data":[]},{"pool":"192.0.2.128/28","option-data":[]}],
   "option-data":[{"name":"routers","code":3,"space":"dhcp4","csv-format":true,"always-send":true,"data":"192.0.2.1"},{"code":222,"space":"dhcp4","csv-format":false,"data":"0102"},{"name":"url","space":"vendor-4491","data":"x"},{"name":"log-servers","space":"dhcp4","data":"192.0.2.7"},{"name":"log-servers","space":"dhcp4","data":"192.0.2.8"}],
   "reservations":[{"hw-address":"02:00:00:00:00:45","ip-address":"192.0.2.45","hostname":"plotter"}]}]}],
 "subnet4":[{"id":8,"subnet":"198.18.32.0/22","option-data":[{"name":"routers","space":"dhcp4","data":"198.18.32.1"}]}]}}`

func dhcp(name string, before, after *ddi.SetState) ddi.SetChange {
	return ddi.SetChange{Zone: ddi.DHCPZone, Name: name + "." + ddi.DHCPZone, Type: ddi.DHCPType, Before: before, After: after}
}

func TestReadDHCPSettings(t *testing.T) {
	socket, _ := keaStub(t, settingsKea)
	c := keaSite(socket)
	got := c.Settings(t.Context())
	if len(got.Problems) > 0 {
		t.Fatal(got.Problems)
	}
	seen := map[string]string{}
	for _, r := range got.Records {
		seen[strings.TrimSuffix(r.Name, ".dhcp.")] = strings.Join(r.Values, " + ") + "|" + r.Policy
	}
	if want := map[string]string{"pool": "192.0.2.100 - 192.0.2.120 + 192.0.2.128 - 192.0.2.143|", "renew-time": "500|", "routers": "192.0.2.1|", "option-222": "0102|it has only a number", "vendor-4491/url": "x|it belongs to the option space vendor-4491",
		"log-servers": "192.0.2.7 + 192.0.2.8|the subnet has it several times"}; !maps.Equal(seen, want) {
		t.Errorf("%q", seen)
	}
	if want := map[string]string{"lease-time": "3000", "renew-time": "1000", "rebind-time": "2000", "domain-name-servers": "192.0.2.10, 192.0.2.11", "domain-name": "floor.test"}; !maps.Equal(got.DHCP.General, want) {
		t.Errorf("%q", got.DHCP.General)
	}
	if got.DHCP.Fixed != "" || !maps.Equal(got.DHCP.Reserved, map[string]string{"192.0.2.45": "plotter"}) {
		t.Error(got.DHCP)
	}
	// The data of an option can be less than another server needs to do the same.
	socket, _ = keaStub(t, strings.Replace(strings.Replace(settingsKea, `{"Dhcp4":{`, `{"Dhcp4":{"option-def":[{"name":"door-code","code":230,"type":"uint8","space":"dhcp4"},{"name":"log-servers","code":1,"space":"vendor-4491"}],`, 1),
		`{"name":"url","space":"vendor-4491","data":"x"}`, `{"name":"door-code","code":230,"space":"dhcp4","data":"17"}`, 1))
	if special := keaSite(socket).Settings(t.Context()).DHCP.Special; len(special) != 2 || !strings.Contains(special["routers"], "always-send") || !strings.Contains(special["door-code"], "option-def") {
		t.Errorf("%q", special)
	}
	for text, x := range map[string][2]string{
		"as a pair in the mode": {`{"Dhcp4":{`, `{"Dhcp4":{"hooks-libraries":[{"library":"/usr/lib/kea/hooks/libdhcp_ha.so"}],`},
		"needs PeerSocket":      {`{"Dhcp4":{`, `{"Dhcp4":{"hooks-libraries":[{"library":"/usr/lib/kea/hooks/libdhcp_ha.so","parameters":{"high-availability":[{"mode":"hot-standby","this-server-name":"a","peers":[{"name":"a","role":"primary"},{"name":"b","role":"standby"}]}]}}],`},
		"in a database":         {`{"Dhcp4":{`, `{"Dhcp4":{"config-control":{"config-databases":[{"type":"mysql"}]},`},
		"hides a password":      {`{"Dhcp4":{`, `{"Dhcp4":{"lease-database":{"password":"*****"},`},
		"settings of its own":   {`{"pool":"192.0.2.128/28","option-data":[]}`, `{"pool":"192.0.2.128/28","client-class":"phones"}`},
	} {
		socket, live := keaStub(t, strings.Replace(settingsKea, x[0], x[1], 1))
		c, before := keaSite(socket), ddi.Fingerprint(live())
		got := c.Settings(t.Context())
		found := strings.Contains(got.DHCP.Fixed, text) || slices.ContainsFunc(got.Records, func(r ddi.Record) bool { return strings.Contains(r.Policy, text) })
		pools := was(0, "192.0.2.100 - 192.0.2.120", "192.0.2.128 - 192.0.2.143")
		if err := c.ChangeSets(t.Context(), []ddi.SetChange{dhcp("pool", pools, nil)}); !found || err == nil || ddi.Fingerprint(live()) != before {
			t.Error(text, got, err)
		}
	}
	c.Socket += "gone"
	if got := c.Settings(t.Context()); got.Problems[ddi.DHCPType] == "" || len(got.Records) > 0 {
		t.Error(got)
	}
}

func TestChangeDHCPSettings(t *testing.T) {
	socket, live := keaStub(t, settingsKea)
	c := keaSite(socket)
	own := func() map[string]any {
		return live()["Dhcp4"].(map[string]any)["shared-networks"].([]any)[0].(map[string]any)["subnet4"].([]any)[0].(map[string]any)
	}
	untouched := func() string {
		all := maps.Clone(live()["Dhcp4"].(map[string]any))
		floor := maps.Clone(all["shared-networks"].([]any)[0].(map[string]any))
		sub := maps.Clone(floor["subnet4"].([]any)[0].(map[string]any))
		for _, k := range []string{"pools", "option-data", "valid-lifetime", "min-valid-lifetime", "max-valid-lifetime", "renew-timer"} {
			delete(sub, k)
		}
		floor["subnet4"] = []any{sub}
		all["shared-networks"] = []any{floor}
		return ddi.Fingerprint(all)
	}
	before, rest := ddi.Fingerprint(live()), untouched()
	pools := was(0, "192.0.2.100 - 192.0.2.120", "192.0.2.128 - 192.0.2.143")
	list := []ddi.SetChange{dhcp("pool", pools, was(0, "192.0.2.100 - 192.0.2.140")), dhcp("lease-time", nil, was(0, "7200")), dhcp("renew-time", was(0, "500"), nil), dhcp("routers", was(0, "192.0.2.1"), was(0, "192.0.2.2, 192.0.2.3")), dhcp("ntp-servers", nil, was(0, "192.0.2.5"))}
	if err := c.Try(t.Context(), list); err != nil || ddi.Fingerprint(live()) != before {
		t.Fatal("a test changed something", err)
	}
	if err := c.ChangeSets(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	sub := own()
	text, _ := json.Marshal([]any{sub["pools"], sub["valid-lifetime"], sub["min-valid-lifetime"], sub["max-valid-lifetime"], sub["renew-timer"], sub["option-data"]})
	if want := `[[{"pool":"192.0.2.100 - 192.0.2.140"}],7200,null,null,null,[{"code":222,"csv-format":false,"data":"0102","space":"dhcp4"},{"data":"x","name":"url","space":"vendor-4491"},{"data":"192.0.2.7","name":"log-servers","space":"dhcp4"},{"data":"192.0.2.8","name":"log-servers","space":"dhcp4"},{"always-send":true,"code":3,"csv-format":true,"data":"192.0.2.2, 192.0.2.3","name":"routers","space":"dhcp4"},{"data":"192.0.2.5","name":"ntp-servers","space":"dhcp4"}]]`; string(text) != want {
		t.Errorf("%s", text)
	}
	if untouched() != rest {
		t.Error("changed something else")
	}
	for _, a := range c.Seen(t.Context(), list, "") {
		if a.State != "new" || a.Problem != "" {
			t.Error(a)
		}
	}
	// Nobody approved this state, so nothing is written on top of it.
	if err := c.ChangeSets(t.Context(), list); !errors.Is(err, ErrPrerequisite) {
		t.Error(err)
	}
	if err := c.ChangeSets(t.Context(), ddi.Reverse(list)); err != nil {
		t.Fatal(err)
	}
	now := c.Settings(t.Context())
	if left, err := ddi.Remaining(list, now.Records); err != nil || len(left) != len(list) {
		t.Error("taking it back left something", left, err)
	}
	for _, bad := range [][]ddi.SetChange{{dhcp("routers", was(0, "192.0.2.1"), nil), forward("x.example.", nil, was(0, "resolver 198.51.100.7:53"))}, {{Zone: "lab.test.", Name: "routers.dhcp.", Type: ddi.DHCPType, After: was(0, "1")}}, {{Zone: ddi.DHCPZone, Name: "lab.test.", Type: ddi.DHCPType, After: was(0, "1")}}, {dhcp("routers", nil, nil)}} {
		if c.ChangeSets(t.Context(), bad) == nil {
			t.Error("accepted", bad)
		}
	}
}

// Both servers of a pair get new settings, one after the other. In between they
// differ, which must neither stop the change nor hide anything else.
func TestDHCPSettingsOnAPair(t *testing.T) {
	ctx, p := t.Context(), startPair(t, "hot-standby", 200*time.Millisecond)
	// The site can name either server first.
	c := keaSite(p.Second.Socket)
	c.PeerSocket = p.First.Socket
	if got := c.Settings(ctx); !strings.Contains(got.DHCP.Fixed, "zonectl changes both servers together") || len(got.Problems) > 0 {
		t.Fatalf("%+v", got)
	}
	c.pairManaged = true
	got := c.Settings(ctx)
	if got.DHCP.Fixed != "" || !slices.Equal(got.DHCP.Pair, []string{"kea2", "kea1"}) || len(got.DHCP.Apart) > 0 {
		t.Fatalf("%+v", got)
	}
	list := []ddi.SetChange{dhcp("routers", nil, was(0, "192.0.2.1")), dhcp("lease-time", nil, was(0, "7200"))}
	p.Refused(p.First, "config-test", "no space")
	if c.Try(ctx, list) == nil || c.ChangeSets(ctx, list) == nil || strings.Contains(p.Steps(), "config-set") {
		t.Fatal("one server refused, and the other one was changed")
	}
	p.Refused(p.First, "config-test", "")
	// Silence is no refusal. Nobody knows then what the server has.
	var no Refusal
	p.Dropped(p.First, "config-test", true)
	if err := c.ChangeSets(ctx, list); err == nil || errors.As(err, &no) {
		t.Fatal("a server that gave no answer counts as one that refused", err)
	}
	p.Dropped(p.First, "config-test", false)
	if err := c.Try(ctx, list); err != nil {
		t.Fatal(err)
	}
	p.Steps()
	change := func(want string) {
		t.Helper()
		if err := c.Joined(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.ChangeSets(ctx, list); err != nil {
			t.Fatal(err)
		}
		if got := p.Steps(); got != want {
			t.Fatalf("%q, want %q", got, want)
		}
	}
	change("kea2 config-test, kea1 config-test, kea2 config-set")
	got = c.Settings(ctx)
	if left, err := ddi.Remaining(list, got.Records); err != nil || len(left) != 2 || !slices.Equal(got.DHCP.Apart, []string{"lease-time", "routers"}) {
		t.Fatalf("a change that reached one server counts as done: %v %+v", err, got.DHCP)
	}
	if err := c.Try(ctx, list); err != nil {
		t.Fatal("the change cannot go on", err)
	}
	p.Steps()
	change("kea1 config-test, kea2 ha-scopes [kea1], kea1 config-set, kea2 ha-scopes []")
	got = c.Settings(ctx)
	if left, err := ddi.Remaining(list, got.Records); err != nil || len(left) != 0 || len(got.DHCP.Apart) > 0 || len(p.Unanswered) > 0 {
		t.Fatalf("%v %+v %v", err, got.DHCP, p.Unanswered)
	}
	// Someone changes one server by hand.
	other := []ddi.SetChange{dhcp("ntp-servers", nil, was(0, "192.0.2.5"))}
	alone := c
	alone.PeerSocket = ""
	if err := c.Joined(ctx); err != nil {
		t.Fatal(err)
	}
	if err := alone.ChangeSets(ctx, other); err == nil {
		t.Fatal("one server of a pair was changed alone")
	}
	sub := p.Subnet(p.Second)
	sub["option-data"] = append(sub["option-data"].([]any), map[string]any{"name": "routers", "data": "192.0.2.9", "space": "dhcp4"})
	if err := c.ChangeSets(ctx, ddi.Reverse(list)); !errors.Is(err, ErrPrerequisite) {
		t.Fatal("overwrote what someone else changed", err)
	}
	if got := c.Settings(ctx); !slices.Equal(got.DHCP.Apart, []string{"routers"}) {
		t.Fatalf("%+v", got.DHCP)
	}
}

func TestDHCPv6Blocks(t *testing.T) {
	socket, live := keaStub(t, kea6)
	c := site6(socket)
	got := c.Settings(t.Context())
	i := slices.IndexFunc(got.Records, func(r ddi.Record) bool { return r.Name == ddi.BlockName+"."+ddi.DHCPZone })
	if i < 0 || !slices.Equal(got.Records[i].Values, []string{"2001:db8:7100::/48 in parts of /64", "2001:db8:7:0:8000::/80 in parts of /96"}) {
		t.Fatalf("%+v", got)
	}
	blocks := &ddi.SetState{Values: got.Records[i].Values}
	list := []ddi.SetChange{dhcp(ddi.BlockName, blocks, was(0, "2001:db8:7100::/48 in parts of /56")), dhcp("dns-servers", nil, was(0, "2001:db8:7::10, 2001:db8:7::11")), dhcp("lease-time", was(0, "60"), was(0, "7200"))}
	if err := c.ChangeSets(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	sub := live()["Dhcp6"].(map[string]any)["subnet6"].([]any)[0].(map[string]any)
	if text, _ := json.Marshal([]any{sub["pd-pools"], sub["valid-lifetime"], sub["option-data"]}); string(text) != `[[{"delegated-len":56,"prefix":"2001:db8:7100::","prefix-len":48}],7200,[{"data":"lab.test","name":"domain-search"},{"data":"2001:db8:7::10, 2001:db8:7::11","name":"dns-servers","space":"dhcp6"}]]` {
		t.Errorf("%s", text)
	}
}
