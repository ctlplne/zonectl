// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zonectl/internal/ddi"
)

const netboxToken = "synthetic-netbox-token-000000000000000000"

type netboxStub struct {
	lock    sync.Mutex // several pages are read at once
	objects map[string][]map[string]any
	tamper  func(path string, offset int, reply map[string]any)
	methods map[string]int
	auth    []string
}

func ref(id int, name string) map[string]any { return map[string]any{"id": id, "name": name} }
func ipRecord(id int, address, name string, iface any, more map[string]any) map[string]any {
	out := map[string]any{"id": id, "address": address, "vrf": nil, "tenant": ref(1, "Facilities"), "status": map[string]any{"value": "active"},
		"role": nil, "dns_name": name, "description": "", "comments": "", "tags": []any{}, "custom_fields": map[string]any{}, "nat_inside": nil,
		"assigned_object_type": nil, "assigned_object_id": nil}
	if iface != nil {
		out["assigned_object_type"], out["assigned_object_id"] = "dcim.interface", iface
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}
func port(id int, mac any) map[string]any {
	out := map[string]any{"id": id, "name": "eth0", "device": ref(id, fmt.Sprintf("node-%d", id)), "mac_address": mac, "primary_mac_address": nil}
	if mac != nil {
		out["primary_mac_address"] = map[string]any{"id": id, "mac_address": mac}
	}
	return out
}
func newStub() *netboxStub {
	return &netboxStub{methods: map[string]int{}, objects: map[string][]map[string]any{
		"ipam/prefixes/?prefix": {{"id": 5, "prefix": "192.0.2.0/24", "vrf": nil, "status": map[string]any{"value": "active"}}},
		"ipam/ip-addresses/":    {ipRecord(1, "192.0.2.45/24", "plotter.lab.test", 1, nil)},
		"dcim/interfaces/":      {port(1, "02:00:00:00:00:45")},
	}}
}

// answer changes what the server says from now on. A read that was given up can
// still be on its way.
func (n *netboxStub) answer(tamper func(string, int, map[string]any)) {
	n.lock.Lock()
	defer n.lock.Unlock()
	n.tamper = tamper
}
func (n *netboxStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.lock.Lock()
	defer n.lock.Unlock()
	n.methods[r.Method]++
	n.auth = append(n.auth, r.Header.Get("Authorization"))
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	if path == "status/" {
		json.NewEncoder(w).Encode(map[string]any{"netbox-version": "4.4.5"})
		return
	}
	key := path
	if path == "ipam/prefixes/" {
		for _, k := range []string{"prefix", "within"} {
			if r.URL.Query().Has(k) {
				key += "?" + k
			}
		}
	}
	all := n.objects[key]
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	// An administrator can set NetBox to send fewer objects than asked for.
	end := min(offset+min(limit, 100), len(all))
	reply := map[string]any{"count": len(all), "next": "http://198.51.100.1/steal", "results": all[min(offset, end):end]}
	if n.tamper != nil {
		n.tamper(path, offset, reply)
	}
	json.NewEncoder(w).Encode(reply)
}

func netboxSite(t *testing.T, url string) Config {
	t.Helper()
	file := filepath.Join(t.TempDir(), "netbox.token")
	if err := os.WriteFile(file, []byte(netboxToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return Config{NetBox: &NetBox{URL: url, TokenFile: file}, Scope: ddi.Scope{Tenant: "lab", Site: "s1", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}}
}

func TestNetBoxHoldsEverythingItCannotImport(t *testing.T) {
	stub := newStub()
	status := func(s string) map[string]any { return map[string]any{"status": map[string]any{"value": s}} }
	stub.objects["ipam/ip-addresses/"] = []map[string]any{
		ipRecord(1, "192.0.2.45/24", "Plotter.Lab.Test", 1, map[string]any{"tags": []any{map[string]any{"slug": "floor-2"}, map[string]any{"slug": "Bad_Tag"}}, "description": "do not copy", "custom_fields": map[string]any{"rack": "R1", "empty": nil}}),
		ipRecord(2, "192.0.2.50/24", "nomac.lab.test", 2, nil),
		ipRecord(3, "192.0.2.51/24", "orphan.lab.test", nil, nil),
		ipRecord(4, "192.0.2.52/24", "reserved.lab.test", 4, status("reserved")),
		ipRecord(5, "192.0.2.53/24", "elsewhere.example", 5, nil),
		ipRecord(6, "192.0.2.54/24", "vip.lab.test", 6, map[string]any{"role": map[string]any{"value": "vip"}}),
		ipRecord(7, "192.0.2.55/24", "", 7, nil),
		ipRecord(8, "192.0.2.56/24", "noowner.lab.test", 8, map[string]any{"tenant": nil}),
		ipRecord(9, "192.0.2.57/24", "twin-a.lab.test", 9, nil),
		ipRecord(10, "192.0.2.57/32", "twin-b.lab.test", 10, nil),
		ipRecord(11, "192.0.2.255/24", "edge.lab.test", 11, nil),
	}
	stub.objects["dcim/interfaces/"] = nil
	for id := 1; id <= 11; id++ {
		var mac any
		if id != 2 {
			mac = fmt.Sprintf("02:00:00:00:01:%02x", id)
		}
		stub.objects["dcim/interfaces/"] = append(stub.objects["dcim/interfaces/"], port(id, mac))
	}
	stub.objects["ipam/prefixes/?within"] = []map[string]any{{"id": 6, "prefix": "192.0.2.64/28", "vrf": nil, "status": map[string]any{"value": "active"}}}
	stub.objects["ipam/ip-ranges/"] = []map[string]any{
		{"id": 1, "start_address": "192.0.2.100/24", "end_address": "192.0.2.149/24", "vrf": nil, "status": map[string]any{"value": "active"}},
		{"id": 2, "start_address": "192.0.2.50/24", "end_address": "192.0.2.59/24", "vrf": nil, "status": map[string]any{"value": "reserved"}},
	}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	got, err := c.ReadPlan(context.Background(), ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rows) != 1 || got.Rows[0].Name != "plotter.lab.test." || got.Rows[0].Tags != "floor-2" || got.Rows[0].Node != "node-1" || got.Rows[0].Owner != "Facilities" {
		t.Fatal("unexpected import", got.Rows)
	}
	if strings.Join(got.Rows[0].Unmapped, ",") != "custom field rack,description,tag Bad_Tag" {
		t.Fatal("unmapped fields not reported", got.Rows[0].Unmapped)
	}
	held := map[string]string{}
	for _, o := range got.Occupied {
		held[o.Object] = o.First + "-" + o.Last + " " + o.Reason
	}
	for object, want := range map[string]string{
		"prefix/6": "192.0.2.64-192.0.2.79 ", "ip-range/1": "192.0.2.100-192.0.2.149 ",
		"ip-address/2": "primary unicast MAC", "ip-address/3": "primary unicast MAC", "ip-address/4": "status is reserved",
		"ip-address/5": "not a plain name", "ip-address/6": "role is vip", "ip-address/7": "no DNS name", "ip-address/8": "no owner",
		"ip-address/9": "repeats", "ip-address/10": "repeats", "ip-address/11": "broadcast",
	} {
		if !strings.Contains(held[object], want) {
			t.Fatalf("%s not held for %q: %q", object, want, held[object])
		}
	}
	if len(held) != 12 {
		t.Fatal("the site's own reservation range must not block itself", held)
	}
	if stub.methods["GET"] == 0 || len(stub.methods) != 1 {
		t.Fatal("NetBox received a write", stub.methods)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "do not copy") {
		t.Fatal("unmapped value was copied")
	}
	again, err := c.ReadPlan(context.Background(), ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"})
	if err != nil || again.Revision != got.Revision || len(got.Revision) != 64 {
		t.Fatal("unstable revision")
	}
	stub.objects["ipam/ip-addresses/"][1]["dns_name"] = "renamed.lab.test"
	if again, err = c.ReadPlan(context.Background(), ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"}); err != nil || again.Revision == got.Revision {
		t.Fatal("an edit to a held record kept the revision")
	}
}

func TestNetBoxKeepsOnlyNamedFields(t *testing.T) {
	stub := newStub()
	long := strings.Repeat("x", maxKeptValue+1)
	stub.objects["ipam/ip-addresses/"] = []map[string]any{
		ipRecord(1, "192.0.2.45/24", "plotter.lab.test", 1, map[string]any{"description": "Second floor", "comments": long, "custom_fields": map[string]any{"rack": "R1", "ports": []any{1, 2}}}),
		ipRecord(2, "192.0.2.50/24", "spare.lab.test", nil, map[string]any{"description": "held", "comments": "private"}),
	}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	c.NetBox.Keep = []string{"description", "comments", "cf_ports"}
	if err := c.NetBox.validate(); err != nil {
		t.Fatal(err)
	}
	got, err := c.ReadPlan(context.Background(), ddi.Range{})
	if err != nil {
		t.Fatal(err)
	}
	if r := got.Rows[0]; len(r.Kept) != 2 || r.Kept["description"] != "Second floor" || r.Kept["cf_ports"] != "[1,2]" || strings.Join(r.Unmapped, ",") != "comments (too long to keep),custom field rack" {
		t.Fatal(r)
	}
	if o := got.Occupied[0]; o.Kept["description"] != "held" || o.Kept["comments"] != "private" {
		t.Fatal(o)
	}
	if !strings.Contains(strings.Join(got.Notes, " "), "Values are kept for description, comments, cf_ports.") {
		t.Fatal(got.Notes)
	}
	stub.objects["ipam/ip-addresses/"][0]["description"] = "Third floor"
	if again, err := c.ReadPlan(context.Background(), ddi.Range{}); err != nil || again.Revision == got.Revision {
		t.Fatal("an edit to a kept value kept the revision", err)
	}
	for _, bad := range [][]string{{"tenant"}, {"cf_"}, {"Description"}, {"comments", "comments"}, {"cf_a b"}} {
		c.NetBox.Keep = bad
		if c.NetBox.validate() == nil {
			t.Error("accepted", bad)
		}
	}
}
func TestNetBoxPagesAndPartialReads(t *testing.T) {
	stub := newStub()
	stub.objects["ipam/ip-addresses/"], stub.objects["dcim/interfaces/"] = nil, nil
	for i := 1; i <= 230; i++ {
		stub.objects["ipam/ip-addresses/"] = append(stub.objects["ipam/ip-addresses/"], ipRecord(i, fmt.Sprintf("192.0.2.%d/24", i), fmt.Sprintf("h%d.lab.test", i), nil, nil))
	}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	got, err := c.ReadPlan(context.Background(), ddi.Range{})
	if err != nil || len(got.Occupied) != 230 {
		t.Fatal("missing pages", len(got.Occupied), err)
	}
	for _, a := range stub.auth {
		if a != "Token "+netboxToken {
			t.Fatal("wrong authorization scheme")
		}
	}
	last := func(path string, offset int) bool { return path == "ipam/ip-addresses/" && offset == 200 }
	for name, tamper := range map[string]func(string, int, map[string]any){
		"total moved": func(p string, o int, r map[string]any) {
			if last(p, o) {
				r["count"] = 229
			}
		},
		"empty page": func(p string, o int, r map[string]any) {
			if last(p, o) {
				r["results"] = []any{}
			}
		},
		"repeated object": func(p string, o int, r map[string]any) {
			if last(p, o) {
				r["results"] = stub.objects["ipam/ip-addresses/"][:30]
			}
		},
		"missing total": func(p string, o int, r map[string]any) {
			if last(p, o) {
				delete(r, "count")
			}
		},
		"foreign VRF": func(p string, o int, r map[string]any) {
			if last(p, o) {
				r["results"] = append([]map[string]any{ipRecord(900, "192.0.2.231/24", "", nil, map[string]any{"vrf": ref(3, "other")})}, stub.objects["ipam/ip-addresses/"][201:]...)
			}
		},
	} {
		stub.answer(tamper)
		got, err := c.ReadPlan(context.Background(), ddi.Range{})
		if err == nil || got.Source.Problem == "" || len(got.Rows)+len(got.Occupied) != 0 || got.Revision != "" {
			t.Fatal("accepted", name, err)
		}
	}
}

// The first real problem must be reported, not that the other reads stopped.
func TestNetBoxReadsStopTogether(t *testing.T) {
	stub := newStub()
	for i := 1; i <= 6000; i++ { // 60 pages
		stub.objects["ipam/ip-addresses/"] = append(stub.objects["ipam/ip-addresses/"], ipRecord(1000+i, fmt.Sprintf("192.0.%d.%d/20", i>>8, i&255), "", nil, nil))
	}
	served := 0
	stub.answer(func(path string, offset int, reply map[string]any) {
		if path == "ipam/ip-addresses/" {
			served++
			if offset == 300 {
				reply["count"] = "many"
			}
		}
	})
	srv := httptest.NewServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	if _, err := c.ReadPlan(context.Background(), ddi.Range{}); err == nil || err.Error() != "invalid NetBox response" {
		t.Fatal(err)
	}
	stub.lock.Lock()
	if served > 40 {
		t.Error("went on after the failure", served)
	}
	stub.lock.Unlock()
	stub.answer(func(path string, _ int, reply map[string]any) {
		if path == "ipam/ip-addresses/" {
			reply["count"] = maxNetBoxObjects + 1
		}
	})
	if _, err := c.ReadPlan(context.Background(), ddi.Range{}); err == nil || err.Error() != "NetBox lists 10001 objects at ipam/ip-addresses, and zonectl reads up to 10000" {
		t.Fatal(err)
	}
}

// While one page follows the other, somebody deletes an address and somebody
// else adds one. The total stays the same, and one live address is on no page.
func TestNetBoxEditsBetweenPages(t *testing.T) {
	fresh := func() (*netboxStub, Config) {
		stub := newStub()
		stub.objects["ipam/ip-addresses/"] = nil
		for i := 1; i <= 200; i++ {
			stub.objects["ipam/ip-addresses/"] = append(stub.objects["ipam/ip-addresses/"], ipRecord(i, fmt.Sprintf("192.0.2.%d/24", i), fmt.Sprintf("h%d.lab.test", i), nil, map[string]any{"last_updated": "2026-01-01T00:00:00Z"}))
		}
		srv := httptest.NewServer(stub)
		t.Cleanup(srv.Close)
		return stub, netboxSite(t, srv.URL)
	}
	for name, edit := range map[string]func(*netboxStub){
		"one goes and one comes": func(s *netboxStub) {
			all := s.objects["ipam/ip-addresses/"]
			s.objects["ipam/ip-addresses/"] = append(append(all[:4:4], all[5:]...), ipRecord(201, "192.0.2.201/24", "new.lab.test", nil, nil))
		},
		"an address moves": func(s *netboxStub) {
			all := slices.Clone(s.objects["ipam/ip-addresses/"])
			all[0] = maps.Clone(all[0])
			all[0]["address"], all[0]["last_updated"] = "192.0.2.240/24", "2026-01-01T00:00:05Z"
			s.objects["ipam/ip-addresses/"] = all
		},
	} {
		stub, c := fresh()
		done := false
		stub.answer(func(path string, offset int, _ map[string]any) {
			if path == "ipam/ip-addresses/" && offset == 0 && !done {
				done = true
				edit(stub) // after this page was put together
			}
		})
		if _, err := c.ReadPlan(context.Background(), ddi.Range{}); err == nil || err.Error() != "NetBox changed during the read" {
			t.Fatal(name, err)
		}
		if got, err := c.ReadPlan(context.Background(), ddi.Range{}); err != nil || len(got.Occupied) != 200 {
			t.Fatal(name, "the next read", err)
		}
	}
}

// NetBox lists a range below a prefix only if both of its ends lie inside.
func TestNetBoxRangesAcrossTheBorder(t *testing.T) {
	stub := newStub()
	span := func(id int, from, to string) map[string]any {
		return map[string]any{"id": id, "start_address": from, "end_address": to, "vrf": nil, "status": map[string]any{"value": "active"}}
	}
	// The routing table holds many more ranges than one site has addresses.
	for i := range 2500 {
		stub.objects["ipam/ip-ranges/"] = append(stub.objects["ipam/ip-ranges/"], span(100+i, fmt.Sprintf("10.%d.%d.10/24", i>>8, i&255), fmt.Sprintf("10.%d.%d.20/24", i>>8, i&255)))
	}
	stub.objects["ipam/ip-ranges/"] = append(stub.objects["ipam/ip-ranges/"], []map[string]any{span(1, "192.0.1.250/16", "192.0.2.5/16"), span(2, "192.0.2.250/16", "192.0.3.9/16"), span(3, "198.18.0.1/24", "198.18.0.9/24"), span(4, "192.0.2.100/24", "192.0.2.149/24")}...)
	iface := port(1, "02:00:00:00:00:45")
	iface["mac_addresses"] = []any{ref(1, "a"), ref(2, "b")}
	stub.objects["dcim/interfaces/"] = []map[string]any{iface}
	stub.objects["ipam/ip-addresses/"][0]["custom_fields"] = map[string]any{"serial": json.Number("9007199254740993")}
	srv := httptest.NewServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	c.NetBox.Keep = []string{"cf_serial"}
	got, err := c.ReadPlan(context.Background(), ddi.Range{})
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]string{}
	for _, o := range got.Occupied {
		held[o.Object] = o.First + "-" + o.Last + " " + o.Reason
	}
	if len(held) != 3 || !strings.HasPrefix(held["ip-range/1"], "192.0.2.0-192.0.2.5 ") || !strings.Contains(held["ip-range/1"], "It goes from 192.0.1.250 to 192.0.2.5.") ||
		!strings.HasPrefix(held["ip-range/2"], "192.0.2.250-192.0.2.255 ") || !strings.HasPrefix(held["ip-range/4"], "192.0.2.100-192.0.2.149 ") {
		t.Fatal(held)
	}
	if r := got.Rows[0]; r.Kept["cf_serial"] != "9007199254740993" || !strings.Contains(strings.Join(r.Unmapped, ","), "other MAC addresses of its interface") {
		t.Fatal("a number was rounded, or an address left out", r)
	}
}

func TestNetBoxConnectionRules(t *testing.T) {
	stub := newStub()
	srv := httptest.NewTLSServer(stub)
	defer srv.Close()
	c := netboxSite(t, srv.URL)
	if _, err := c.ReadPlan(context.Background(), ddi.Range{}); err == nil || err.Error() != "NetBox certificate is not trusted" || len(stub.auth) != 0 {
		t.Fatal("token sent to an untrusted server", err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c.NetBox.CAFile = ca
	if got, err := c.ReadPlan(context.Background(), ddi.Range{}); err != nil || len(got.Rows) != 1 {
		t.Fatal("trusted server refused", err)
	}
	leaked := false
	thief := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer thief.Close()
	for code, want := range map[int]string{302: "NetBox HTTP 302", 401: "NetBox refused this token", 403: "NetBox refused this token", 502: "NetBox HTTP 502"} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", thief.URL)
			w.WriteHeader(code)
		}))
		_, err := netboxSite(t, bad.URL).ReadPlan(context.Background(), ddi.Range{})
		bad.Close()
		if err == nil || err.Error() != want || leaked {
			t.Fatal(code, err, leaked)
		}
	}
	stop := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stop }))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, err := netboxSite(t, slow.URL).ReadPlan(ctx, ddi.Range{})
	cancel()
	close(stop)
	slow.Close()
	if err == nil || err.Error() != "NetBox did not answer in time" {
		t.Fatal("timeout reported as something else", err)
	}
	for _, url := range []string{"http://netbox.example/", "http://192.0.2.9:8080", "ftp://127.0.0.1", "https://user@netbox.example", "https://netbox.example/?a=1", "http://localhost:8080", ""} {
		if (NetBox{URL: url, TokenFile: "/t"}).validate() == nil {
			t.Fatal("accepted", url)
		}
	}
	for _, url := range []string{"https://netbox.example/base", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if err := (NetBox{URL: url, TokenFile: "/t"}).validate(); err != nil {
			t.Fatal(url, err)
		}
	}
}
