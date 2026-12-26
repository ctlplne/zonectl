// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/standin"
	"zonectl/internal/store"
)

// Run with make db-test. PostgreSQL is real and listens only on a Unix socket in
// a private directory. Kea and Route 53 are imitations. DNS stays in memory.
// This checks zonectl's own SQL, state and API. It says nothing about real
// providers or clients, which only the lab covers.

func postgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dir, err := os.MkdirTemp("", "zpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	data := filepath.Join(dir, "d")
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		if out, err := cmd.CombinedOutput(); err != nil {
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			t.Fatal(name, err, string(out), string(log))
		}
	}
	run("initdb", "-D", data, "-A", "trust", "-U", "postgres", "--no-sync", "-E", "UTF8", "--locale=C")
	run("pg_ctl", "-D", data, "-w", "-l", filepath.Join(dir, "log"), "-o", "-c listen_addresses='' -c fsync=off -k "+dir, "start")
	t.Cleanup(func() {
		exec.Command("pg_ctl", "-D", data, "-w", "-m", "immediate", "stop").Run()
	})
	cmd := exec.Command("psql", "-qX", "-v", "ON_ERROR_STOP=1", "-h", dir, "-U", "postgres", "-d", "postgres")
	cmd.Stdin = strings.NewReader(store.Schema + "\nALTER ROLE zonectl_runtime LOGIN;\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	conf, err := pgxpool.ParseConfig("host=" + dir + " user=zonectl_runtime dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	// The same limit that serve uses, usually 80. On a busy computer, initdb finds
	// room for fewer connections than its default.
	limit, err := databaseLimit(context.Background(), conf)
	if err != nil || limit < 16 {
		t.Fatal(limit, err)
	}
	conf.MaxConns = int32(limit)
	pool, err := pgxpool.NewWithConfig(context.Background(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

type bench struct {
	*Server
	t       *testing.T
	zones   *standin.Memory
	cloud   *standin.Server
	mu      sync.Mutex
	kea     map[string]any
	leases  []any
	keaSets int
	keaKept int    // how often Kea wrote its configuration to its file
	more    string // a further zone that the name server knows
	keaNo   string // a command that Kea refuses
	tokens  map[string]string
	dnsDown atomic.Bool
}

func (b *bench) serveKea(path string) {
	l, err := net.Listen("unix", path)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			var in struct {
				Command   string
				Arguments map[string]any
			}
			json.Unmarshal(line, &in)
			b.mu.Lock()
			out := map[string]any{"result": 0}
			switch in.Command {
			case b.keaNo:
				out = map[string]any{"result": 1, "text": "refused by the test"}
			case "config-get":
				out["arguments"] = b.kea
			case "lease4-get-all", "lease6-get-all":
				out["arguments"] = map[string]any{"leases": b.leases}
			case "config-set":
				b.kea = in.Arguments
				b.keaSets++
			case "config-write":
				b.keaKept++
			}
			json.NewEncoder(c).Encode(out)
			b.mu.Unlock()
			c.Close()
		}
	}()
}

type conns struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *conns) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *conns) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *conns) Addr() net.Addr { return &net.TCPAddr{} }

// serveDNS answers from the same records for the authority and the resolver.
func (b *bench) serveDNS() {
	l := &conns{c: make(chan net.Conn), done: make(chan struct{})}
	restore := provider.SetDNSDialer(func(ctx context.Context, _, _ string) (net.Conn, error) {
		if b.dnsDown.Load() {
			return nil, errors.New("refused")
		}
		here, there := net.Pipe()
		select {
		case l.c <- there:
			return here, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg).SetReply(q)
		m.Authoritative, m.RecursionAvailable = true, true
		x := q.Question[0]
		zone := "lab.test."
		if strings.HasSuffix(x.Name, "in-addr.arpa.") {
			zone = "2.0.192.in-addr.arpa."
		}
		if strings.HasSuffix(x.Name, "ip6.arpa.") {
			zone = reverse6
		}
		if b.more != "" && dns.IsSubDomain(b.more, x.Name) {
			zone = b.more
		}
		sets, _ := b.zones.List(zone)
		found := false
		for _, s := range sets {
			if s.Name != strings.ToLower(x.Name) {
				continue
			}
			found = true
			if s.Type == dns.TypeToString[x.Qtype] {
				for _, v := range s.Values {
					if rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", s.Name, s.TTL, s.Type, v)); err == nil {
						m.Answer = append(m.Answer, rr)
					}
				}
			}
		}
		if len(m.Answer) == 0 {
			if !found {
				m.Rcode = dns.RcodeNameError
			}
			soa, _ := dns.NewRR(zone + " 20 IN SOA ns.lab.test. host.lab.test. 1 2 3 4 5")
			m.Ns = []dns.RR{soa}
		}
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	b.t.Cleanup(func() { restore(); srv.Shutdown() })
}

func newBench(t *testing.T) *bench {
	t.Helper()
	dir := t.TempDir()
	short, err := os.MkdirTemp("", "zk") // Unix socket paths have a short limit.
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(short) })
	b := &bench{t: t, tokens: map[string]string{}}
	soa := "ns1.example. host.example. 1 7200 900 1209600 86400"
	b.zones = &standin.Memory{Zones: map[string][]standin.Set{
		"lab.test.":             {{Name: "lab.test.", Type: "SOA", TTL: 900, Values: []string{soa}}, {Name: "plotter.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.46"}}},
		"2.0.192.in-addr.arpa.": {{Name: "2.0.192.in-addr.arpa.", Type: "SOA", TTL: 900, Values: []string{soa}}},
	}}
	json.Unmarshal([]byte(`{"Dhcp4":{"dhcp-ddns":{"enable-updates":false},"subnet4":[{"id":7,"subnet":"192.0.2.0/24","valid-lifetime":28800,"pools":[{"pool":"192.0.2.100-192.0.2.149"}],
	 "option-data":[{"name":"domain-name-servers","data":"192.0.2.10"},{"name":"domain-name","data":"lab.test"}],"reservations":[]}]}}`), &b.kea)
	b.leases = []any{}
	b.serveKea(short + "/k")
	b.serveDNS()
	b.cloud = &standin.Server{Provider: "route53", Store: b.zones, Zones: map[string]string{"ZFORWARD": "lab.test.", "ZREVERSE": "2.0.192.in-addr.arpa."},
		Accounts: []standin.Account{{ID: "AKIASYNTHETICREAD", Secret: "synthetic-secret-read"}, {ID: "AKIASYNTHETICWRIT", Secret: "synthetic-secret-write", Write: true}}}
	web := httptest.NewServer(b.cloud)
	t.Cleanup(web.Close)
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	scope := ddi.Scope{Tenant: "demo", Site: "bench", Domain: "office", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	b.Server = &Server{HoldSeconds: 5, Delegated: ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"},
		Provider: provider.Config{Scope: scope, Socket: short + "/k", Authority: "192.0.2.10:5300", Resolver: "192.0.2.10:53",
			Cloud: &provider.Cloud{Provider: "route53", Forward: "ZFORWARD", Reverse: "ZREVERSE", Endpoint: web.URL, CredentialFile: file("read", `{"AccessKeyID":"AKIASYNTHETICREAD","SecretAccessKey":"synthetic-secret-read"}`)}},
		Execution: provider.Grant{Scope: scope, Socket: short + "/k", Lock: filepath.Join(dir, "lock"), Exclusive: true, UpdateKeyFile: file("write", `{"AccessKeyID":"AKIASYNTHETICWRIT","SecretAccessKey":"synthetic-secret-write"}`)}}
	if err := b.Provider.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := b.Provider.Manage(b.Execution); err != nil {
		t.Fatal(err)
	}
	for id, role := range map[string]string{"netops": "operator", "developer": "requester", "reviewer": "approver", "client": "observer", "trstctl": validatorRole} {
		b.tokens[id] = "synthetic-token-for-" + id + strings.Repeat("0", 24)
		b.Users = append(b.Users, User{id, role, digest(b.tokens[id])})
	}
	b.DB = store.DB{Scope: scope, Pool: postgres(t)}
	b.do("netops", "refresh", "address,name,device,owner\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,Facilities\n", 200, nil)
	return b
}

func (b *bench) do(who, path string, body any, want int, out any) string {
	b.t.Helper()
	w := b.try(who, path, body)
	if w.Code != want {
		b.t.Fatalf("%s %s: %d, want %d: %s", who, path, w.Code, want, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			b.t.Fatal(err)
		}
	}
	return w.Body.String()
}

// try sends one request and leaves the judgement to the caller.
func (b *bench) try(who, path string, body any) *httptest.ResponseRecorder {
	method, raw := "GET", ""
	switch v := body.(type) {
	case nil:
	case string:
		method, raw = "POST", v
	default:
		x, _ := json.Marshal(v)
		method, raw = "POST", string(x)
	}
	r := httptest.NewRequest(method, "http://"+endpoint+"/v1/"+path, strings.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+b.tokens[who])
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	// Browsers refuse an answer that is more than one JSON document.
	if !json.Valid(w.Body.Bytes()) {
		b.t.Errorf("%s %s: no single JSON document: %.300s", method, path, w.Body.String())
	}
	return w
}

type obj = map[string]any

const reverse6 = "0.0.0.0.7.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."

func (b *bench) approved(id, n string) store.Work {
	b.t.Helper()
	var w store.Work
	b.do("developer", "request", obj{"ID": id, "Request": obj{"Name": "printer-" + n + ".lab.test", "Device": "02:00:00:00:00:" + n, "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}, 200, &w)
	b.do("reviewer", "approve", obj{"ID": id, "Revision": w.Revision}, 200, &w)
	return w
}
func (b *bench) state(id string) string {
	b.t.Helper()
	var list []store.Work
	b.do("netops", "changes", nil, 200, &list)
	for _, w := range list {
		if w.Plan.ID == id {
			return w.State
		}
	}
	return ""
}
func (b *bench) values(name string) string {
	sets, _ := b.zones.List("lab.test.")
	for _, s := range sets {
		if s.Name == name {
			return strings.Join(s.Values, " ")
		}
	}
	return ""
}
func stamp(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }

func TestDatabaseProblemsNameTheirCause(t *testing.T) {
	good := postgres(t).Config().ConnConfig
	base := "host=" + good.Host + " dbname=postgres sslmode=disable connect_timeout=2 password=synthetic-secret "
	try := func(conn string) string {
		t.Helper()
		t.Setenv("ZONECTL_DB", conn)
		pool, err := openPool(t.Context(), 4)
		if err == nil {
			defer pool.Close()
			db := store.DB{Scope: ddi.Scope{Tenant: "demo", Site: "bench", Domain: "main", View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 1}, Pool: pool}
			if err = db.Do(t.Context(), false, func(*store.Tx) error { return nil }); err == nil {
				t.Fatal("accepted", conn)
			}
			err = databaseProblem(err)
		}
		if strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("the password reached the message")
		}
		return err.Error()
	}
	for conn, want := range map[string]string{
		"host=127.0.0.1 port=1 user=zonectl_runtime dbname=postgres sslmode=disable password=synthetic-secret": "127.0.0.1:1",
		base + "user=nobody":   `role "nobody" does not exist`,
		base + "user=postgres": "too many rights",
	} {
		if got := try(conn); !strings.HasPrefix(got, "cannot use the database.") || !strings.Contains(got, want) {
			t.Errorf("%s: %s", want, got)
		}
	}
}

func TestCancelFreesTheClaim(t *testing.T) {
	b := newBench(t)
	w := b.approved("printer-07-001", "07")
	b.do("netops", "schedule", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Start": stamp(time.Hour), "Until": stamp(2 * time.Hour)}, 200, nil)
	b.do("netops", "cancel", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "x"}, 403, nil)
	b.do("developer", "cancel", obj{"ID": w.Plan.ID, "Revision": strings.Repeat("0", 64), "Reason": "x"}, 409, nil)
	b.do("developer", "cancel", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "Wrong building"}, 200, &w)
	b.do("developer", "cancel", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Reason": "again"}, 200, nil)
	if w.State != "cancelled" || !strings.Contains(b.do("netops", "evidence?id="+w.Plan.ID, nil, 200, nil), "Wrong building") {
		t.Fatal(w.State)
	}
	var win windowReport
	if b.do("netops", "windows", nil, 200, &win); win.Schedules[0].State != "cancelled" {
		t.Fatal("schedule survived its request", win.Schedules)
	}
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 409, nil)
	again := b.approved("printer-07-002", "07")
	if again.Plan.Claim.Address != w.Plan.Claim.Address || b.keaSets != 0 || b.cloud.Writes != 0 {
		t.Fatal("address not free, or a provider was written", again.Plan.Claim, b.keaSets, b.cloud.Writes)
	}
	b.do("netops", "apply", obj{"ID": again.Plan.ID, "Revision": again.Revision}, 200, &again)
	b.do("reviewer", "cancel", obj{"ID": again.Plan.ID, "Revision": again.Revision, "Reason": "late"}, 409, nil)
	if b.state(again.Plan.ID) != "awaiting-observation" {
		t.Fatal(b.state(again.Plan.ID))
	}
}

func TestDeviceCheckAndVerification(t *testing.T) {
	b := newBench(t)
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, &w)
	var c ddi.DeviceCheck
	if b.do("developer", "device?id="+w.Plan.ID, nil, 200, &c); !c.Complete || !c.Expected || len(c.Drift) != 0 {
		t.Fatal(c)
	}
	b.do("developer", "device?id=missing-01", nil, 404, nil)
	// An eight hour lease that was renewed an hour ago.
	now := time.Now().Unix()
	b.mu.Lock()
	b.leases = []any{obj{"ip-address": "192.0.2.50", "hw-address": "02:00:00:00:00:07", "cltt": now - 3600, "valid-lft": 28800, "state": 0, "subnet-id": 7}}
	b.mu.Unlock()
	report := obj{"ID": w.Plan.ID, "Revision": w.Revision, "Device": "02:00:00:00:00:07", "Address": "192.0.2.50", "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": "192.0.2.50", "Reverse": "printer-07.lab.test.", "Location": "bench/internal", "Bound": now - 18000, "Renewed": now - 3600, "Queried": now - 300, "Lifetime": 28800}
	if got := b.do("client", "observe", report, 409, nil); !regexp.MustCompile(`the report is 3\d\d seconds old\. Collect a new one`).MatchString(got) {
		t.Fatal(got)
	}
	report["Queried"] = now
	b.do("client", "observe", report, 200, nil)
	b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, []standin.Set{{Name: "printer-07.lab.test.", Type: "A", TTL: 20, Values: []string{"192.0.2.77"}}})
	if b.do("developer", "device?id="+w.Plan.ID, nil, 200, &c); !strings.Contains(strings.Join(c.Drift, ";"), "A is 192.0.2.77") {
		t.Fatal(c.Drift)
	}
	b.dnsDown.Store(true)
	if b.do("developer", "device?id="+w.Plan.ID, nil, 200, &c); c.Complete || len(c.Drift) != 0 {
		t.Fatal("judged without DNS", c)
	}
}

func TestFreezeAndSchedule(t *testing.T) {
	b := newBench(t)
	ctx := context.Background()
	w := b.approved("printer-07-001", "07")
	b.do("developer", "freeze", obj{"ID": "freeze-01", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Holiday"}, 403, nil)
	b.do("netops", "freeze", obj{"ID": "freeze-01", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Holiday"}, 200, nil)
	if got := b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 409, nil); !strings.Contains(got, "frozen until") || b.state(w.Plan.ID) != "approved" {
		t.Fatal(got)
	}
	b.do("netops", "schedule", obj{"ID": w.Plan.ID, "Revision": w.Revision, "Start": stamp(0), "Until": stamp(time.Hour)}, 200, nil)
	run := func(at time.Time) {
		t.Helper()
		if err := b.runDue(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	run(time.Now().Add(time.Second))
	b.do("netops", "unfreeze", obj{"ID": "freeze-01", "Reason": "me"}, 403, nil)
	b.do("reviewer", "unfreeze", obj{"ID": "freeze-01", "Reason": "Outage repair"}, 200, nil)
	b.cloud.Set(func(s *standin.Server) {
		s.Before = func(typ string) error {
			if typ == "PTR" {
				return errors.New("down")
			}
			return nil
		}
	})
	run(time.Now().Add(time.Second))
	var win windowReport
	if b.do("netops", "windows", nil, 200, &win); win.Schedules[0].Attempts != 1 || win.Schedules[0].State != "running" || b.state(w.Plan.ID) != "publishing-PTR" {
		t.Fatal(win.Schedules, b.state(w.Plan.ID))
	}
	b.do("netops", "freeze", obj{"ID": "freeze-02", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Again"}, 200, nil)
	b.cloud.Set(func(s *standin.Server) { s.Before = nil })
	run(time.Now().Add(30 * time.Second))
	if b.state(w.Plan.ID) != "awaiting-observation" || b.keaSets != 1 || b.cloud.Writes != 2 {
		t.Fatal("not finished exactly once", b.state(w.Plan.ID), b.keaSets, b.cloud.Writes)
	}
	b.do("reviewer", "unfreeze", obj{"ID": "freeze-02", "Reason": "done"}, 200, nil)
	late := b.approved("printer-08-001", "08")
	b.do("netops", "schedule", obj{"ID": late.Plan.ID, "Revision": late.Revision, "Start": stamp(time.Minute), "Until": stamp(2 * time.Minute)}, 200, nil)
	run(time.Now().Add(3 * time.Minute))
	run(time.Now().Add(4 * time.Minute))
	b.do("netops", "windows", nil, 200, &win)
	if s := win.Schedules[len(win.Schedules)-1]; s.State != "missed" || s.Attempts != 0 || b.state(late.Plan.ID) != "approved" {
		t.Fatal(s, b.state(late.Plan.ID))
	}
	b.do("netops", "schedule", obj{"ID": late.Plan.ID, "Revision": late.Revision, "Start": stamp(0), "Until": stamp(time.Hour)}, 200, nil)
	for i := range b.Users {
		if b.Users[i].ID == "netops" {
			b.Users[i].Role = "observer"
		}
	}
	run(time.Now().Add(time.Second))
	if b.state(late.Plan.ID) != "approved" {
		t.Fatal("ran with authority that was taken away")
	}
}

// verified lets the device of a published change report itself.
func (b *bench) verified(id, mac, address string) store.Work {
	b.t.Helper()
	var w store.Work
	var all []store.Work
	b.do("netops", "changes", nil, 200, &all)
	for _, x := range all {
		if x.Plan.ID == id {
			w = x
		}
	}
	now := time.Now().Unix()
	b.mu.Lock()
	b.leases = append(b.leases, obj{"ip-address": address, "hw-address": "02:00:00:00:00:" + mac, "cltt": now - 5, "valid-lft": 30, "state": 0, "subnet-id": 7})
	b.mu.Unlock()
	b.do("client", "observe", obj{"ID": id, "Revision": w.Revision, "Device": "02:00:00:00:00:" + mac, "Address": address, "DNS": "192.0.2.10", "Domain": "lab.test", "Forward": address, "Reverse": "printer-" + mac + ".lab.test.",
		"Location": "bench/internal", "Bound": now - 20, "Renewed": now - 5, "Queried": now, "Lifetime": 30}, 200, &w)
	if w.State != "verified" {
		b.t.Fatal(w.State)
	}
	return w
}

// The old printer goes only after a real client has verified the new one.
func TestScheduledRetirementWaits(t *testing.T) {
	b := newBench(t)
	ctx, verify := context.Background(), b.verified
	run := func(at time.Time) {
		t.Helper()
		if err := b.runDue(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	last := func(id string) ddi.Schedule {
		t.Helper()
		var win windowReport
		b.do("netops", "windows", nil, 200, &win)
		for _, s := range win.Schedules {
			if s.ID == id {
				return s
			}
		}
		t.Fatal("no schedule", id)
		return ddi.Schedule{}
	}
	old := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": old.Plan.ID, "Revision": old.Revision}, 200, nil)
	old = verify(old.Plan.ID, "07", "192.0.2.50")
	next := b.approved("printer-08-001", "08")
	b.do("developer", "retire", obj{"ID": old.Plan.ID, "Revision": old.Revision, "Reason": "replaced"}, 200, &old)
	plan := func(w store.Work, after ...string) obj {
		return obj{"ID": w.Plan.ID, "Revision": w.Revision, "Start": stamp(0), "Until": stamp(time.Hour), "After": after}
	}
	b.do("netops", "schedule", plan(old, next.Plan.ID), 409, nil) // Not approved yet.
	b.do("reviewer", "review", obj{"ID": old.Plan.ID, "Revision": old.Revision}, 200, &old)
	b.do("netops", "schedule", plan(old, "missing-01"), 409, nil)
	b.do("netops", "schedule", plan(old, old.Plan.ID), 409, nil)
	b.do("netops", "schedule", obj{"ID": old.Plan.ID, "Revision": old.Revision, "Start": stamp(0), "Until": stamp(time.Hour), "After": "printer-08-001"}, 400, nil)
	b.do("netops", "schedule", plan(old, next.Plan.ID), 200, nil)
	if got := b.do("netops", "schedule", plan(next, old.Plan.ID), 409, nil); !strings.Contains(got, "wait for each other") {
		t.Fatal(got)
	}
	writes := b.cloud.Writes
	run(time.Now().Add(time.Second))
	if got := b.do("netops", "withdraw", obj{"ID": old.Plan.ID, "Revision": old.Revision}, 409, nil); !strings.Contains(got, "printer-08-001 is approved and must be verified") {
		t.Fatal(got)
	}
	if s := last(old.Plan.ID); s.State != "waiting" || s.Attempts != 0 || b.state(old.Plan.ID) != "retire-approved" || b.cloud.Writes != writes {
		t.Fatal("did not wait", s, b.state(old.Plan.ID))
	}
	b.do("netops", "apply", obj{"ID": next.Plan.ID, "Revision": next.Revision}, 200, nil)
	run(time.Now().Add(time.Second)) // Published is not verified.
	if s := last(old.Plan.ID); s.Attempts != 0 {
		t.Fatal("started before a client was seen", s)
	}
	next = verify(next.Plan.ID, "08", next.Plan.Claim.Address)
	writes = b.cloud.Writes
	run(time.Now().Add(time.Second))
	if s := last(old.Plan.ID); s.State != "finished" || s.Attempts != 1 || b.state(old.Plan.ID) != "on-hold" || b.cloud.Writes != writes+2 {
		t.Fatal(s, b.state(old.Plan.ID), b.cloud.Writes-writes)
	}
	if b.state(next.Plan.ID) != "verified" {
		t.Fatal("the new printer changed")
	}

	// A cancelled or replaced change can never release the one behind it.
	third, fourth, fifth := b.approved("printer-09-001", "09"), b.approved("printer-10-001", "10"), b.approved("printer-11-001", "11")
	b.do("netops", "schedule", plan(fourth, third.Plan.ID), 200, nil)
	b.do("netops", "schedule", plan(fifth, next.Plan.ID, old.Plan.ID), 200, nil)
	b.do("developer", "cancel", obj{"ID": third.Plan.ID, "Revision": third.Revision, "Reason": "not needed"}, 200, nil)
	b.do("developer", "retire", obj{"ID": next.Plan.ID, "Revision": next.Revision, "Reason": "leaving"}, 200, nil)
	run(time.Now().Add(time.Second))
	if s := last(fourth.Plan.ID); s.State != "stopped" || !strings.Contains(s.Last, "printer-09-001 was cancelled") {
		t.Fatal(s)
	}
	if s := last(fifth.Plan.ID); s.State != "stopped" || !strings.Contains(s.Last, "printer-08-001 was changed") {
		t.Fatal(s)
	}
	b.do("netops", "schedule", plan(fourth, third.Plan.ID), 409, nil)
	b.do("netops", "schedule", plan(fourth, old.Plan.ID), 200, nil)
	run(time.Now().Add(2 * time.Hour))
	if s := last(fourth.Plan.ID); s.State != "missed" || !strings.Contains(s.Last, "printer-07-001 is on-hold and must be retired") || b.state(fourth.Plan.ID) != "approved" {
		t.Fatal(s)
	}
}

// restoreInto loads a dump into a new database and connects as the runtime role.
func restoreInto(t *testing.T, pool *pgxpool.Pool, name, dump string) *pgxpool.Pool {
	t.Helper()
	host := pool.Config().ConnConfig.Host
	for _, args := range [][]string{{"createdb", "-h", host, "-U", "postgres", name}, {"psql", "-qX", "-v", "ON_ERROR_STOP=1", "-h", host, "-U", "postgres", "-d", name, "-f", dump}} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatal(args[0], err, string(out))
		}
	}
	conf := pool.Config()
	conf.ConnConfig.Database = name
	next, err := pgxpool.NewWithConfig(context.Background(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.Close)
	return next
}

func TestRestoreRechecksLeaseHolder(t *testing.T) {
	b := newBench(t)
	w := b.approved("printer-07-001", "07")
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	read := func() restoreReport {
		t.Helper()
		var report restoreReport
		b.do("reviewer", "restore", nil, 200, &report)
		if len(report.Items) != 1 {
			t.Fatalf("expected one change, got %+v", report)
		}
		return report
	}
	lease := func(device string, end int64) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.leases = []any{obj{"ip-address": w.Plan.Claim.Address, "hw-address": device, "cltt": end - 600, "valid-lft": 600, "state": 0, "subnet-id": 7}}
	}
	before := read()
	writes, sets := b.cloud.Writes, b.keaSets
	until := time.Now().Unix() + 300
	lease("02:00:00:00:00:08", until)
	conflict := read()
	if conflict.Items[0].Problem == "" || conflict.Revision == before.Revision {
		t.Fatalf("a different lease holder went unnoticed: %+v", conflict)
	}
	accept := func(r restoreReport, want int) {
		t.Helper()
		b.do("reviewer", "restore", obj{"Revision": r.Revision, "Reason": "Restore after disk loss"}, want, nil)
	}
	accept(before, 409)
	accept(conflict, 409)
	lease(w.Plan.Claim.Device, until)
	current := read()
	if current.Items[0].Problem != "" || current.Revision == before.Revision {
		t.Fatalf("lease evidence missing: %+v", current)
	}
	accept(before, 409)
	// Renewing the same lease changes its end, not who has the address.
	lease(w.Plan.Claim.Device, until+50)
	accept(current, 200)
	if b.cloud.Writes != writes || b.keaSets != sets {
		t.Fatal("restoring management wrote to a provider")
	}
}

func TestRestoredDatabaseIsFenced(t *testing.T) {
	b := newBench(t)
	apply := func(w store.Work, want int) string {
		t.Helper()
		return b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, want, nil)
	}
	first, second, third := b.approved("printer-07-001", "07"), b.approved("printer-08-001", "08"), b.approved("printer-09-001", "09")
	apply(first, 200)
	// Other machines stand by. One stopped before the backup was made.
	machine := func() *bench {
		s := *b.Server
		s.Execution.Lock = filepath.Join(t.TempDir(), "lock")
		return b.on(&s)
	}
	standby, early := machine(), machine()
	follow := func(x *bench) {
		t.Helper()
		if err := x.remember(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	follow(standby)
	follow(early)
	var clean restoreReport
	if b.do("reviewer", "restore", nil, 200, &clean); clean.Older || len(clean.Items) != 3 || len(clean.Unknown) != 0 {
		t.Fatalf("%+v", clean)
	}
	dump := filepath.Join(t.TempDir(), "dump.sql")
	if out, err := exec.Command("pg_dump", "-h", b.DB.Pool.Config().ConnConfig.Host, "-U", "postgres", "-f", dump, "postgres").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}

	// After the backup, 08 is published and 10 is new. Someone removes 07.
	apply(second, 200)
	tenth := b.approved("printer-10-001", "10")
	apply(tenth, 200)
	follow(standby)
	b.mu.Lock()
	sub := b.kea["Dhcp4"].(map[string]any)["subnet4"].([]any)[0].(map[string]any)
	sub["reservations"] = slices.DeleteFunc(sub["reservations"].([]any), func(r any) bool { return r.(map[string]any)["hw-address"] == "02:00:00:00:00:07" })
	b.mu.Unlock()
	b.zones.Apply("lab.test.", []standin.Set{{Name: "printer-07.lab.test.", Type: "A"}}, nil)
	rev := "50.2.0.192.in-addr.arpa."
	b.zones.Apply("2.0.192.in-addr.arpa.", []standin.Set{{Name: rev, Type: "PTR"}}, nil)

	b.DB.Pool = restoreInto(t, b.DB.Pool, "restored", dump)
	standby.DB.Pool, early.DB.Pool = b.DB.Pool, b.DB.Pool
	keaSets, writes := b.keaSets, b.cloud.Writes
	// Ordinary use soon passes the old event number. The guard must stay.
	for range 40 {
		b.do("netops", "refresh", "address,name,device,owner\n192.0.2.45,plotter.lab.test,02:00:00:00:00:45,Facilities\n", 200, nil)
	}
	for _, w := range []store.Work{second, third} {
		if got := apply(w, 409); !strings.Contains(got, "restored from a backup") {
			t.Fatal(got)
		}
	}
	if err := b.runDue(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	// The standby never wrote itself, and takes over now.
	follow(standby)
	if got := standby.do("netops", "apply", obj{"ID": third.Plan.ID, "Revision": third.Revision}, 409, nil); !strings.Contains(got, "restored from a backup") {
		t.Fatal(got)
	}
	if b.keaSets != keaSets || b.cloud.Writes != writes {
		t.Fatal("wrote from an older database")
	}
	var r restoreReport
	b.do("netops", "restore", nil, 200, &r)
	next := map[string]string{}
	for _, x := range r.Items {
		if x.Problem != "" {
			t.Fatal(x)
		}
		next[x.ID] = x.State + " " + x.Next
	}
	if !r.Older || next["printer-07-001"] != "awaiting-observation superseded" || next["printer-08-001"] != "approved awaiting-observation" || next["printer-09-001"] != "approved approved" ||
		len(r.Unknown) != 1 || r.Unknown[0].Device != "02:00:00:00:00:10" {
		t.Fatalf("%+v", r)
	}
	b.do("netops", "restore", obj{"Revision": r.Revision, "Reason": "mine"}, 403, nil)
	b.do("reviewer", "restore", obj{"Revision": strings.Repeat("0", 64), "Reason": "stale"}, 409, nil)
	b.do("reviewer", "restore", obj{"Revision": r.Revision, "Reason": "Disk failure, backup of this morning"}, 200, &r)
	if r.Older || b.state("printer-07-001") != ddi.Superseded || b.state("printer-08-001") != "awaiting-observation" {
		t.Fatal(r.Older, b.state("printer-07-001"), b.state("printer-08-001"))
	}
	// Writes work again, and neither the live nor the unknown device loses its
	// address. One approver settles it for every machine.
	for _, x := range []*bench{standby, early} {
		follow(x)
		if x.do("reviewer", "restore", nil, 200, &r); r.Older {
			t.Fatal("still fenced on another machine")
		}
	}
	apply(third, 200)
	again := b.approved("printer-11-001", "11")
	if got := again.Plan.Claim.Address; got == tenth.Plan.Claim.Address || got == second.Plan.Claim.Address || got == third.Plan.Claim.Address {
		t.Fatal("gave away a live address", got)
	}
	apply(again, 200)
	if b.do("netops", "restore", nil, 200, &r); r.Older {
		t.Fatal("still fenced")
	}

	// A half-removed device needs a person first.
	b.zones.Apply("2.0.192.in-addr.arpa.", []standin.Set{{Name: ddiReverse(t, second.Plan.Claim.Address), Type: "PTR"}}, nil)
	b.do("reviewer", "restore", nil, 200, &r)
	if got := b.do("reviewer", "restore", obj{"Revision": r.Revision, "Reason": "x"}, 409, nil); !strings.Contains(got, "reverse record") {
		t.Fatal(got)
	}
	// An unreadable note counts as a warning, never as permission.
	os.WriteFile(b.notesAt(b.Execution.Lock).path, []byte("?"), 0600)
	apply(b.approved("printer-12-001", "12"), 409)
}

func ddiReverse(t *testing.T, address string) string {
	t.Helper()
	name, err := dns.ReverseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func TestWebhookSurvivesOutages(t *testing.T) {
	b := newBench(t)
	var mu sync.Mutex
	var got []notice
	var down atomic.Bool
	secret := strings.Repeat("s", 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var at int64
		for _, f := range strings.Split(r.Header.Get("Zonectl-Signature"), ",") {
			if v, ok := strings.CutPrefix(f, "t="); ok {
				json.Unmarshal([]byte(v), &at)
			}
		}
		if signNotice([]byte(secret), raw, at) != r.Header.Get("Zonectl-Signature") {
			t.Error("bad signature")
		}
		if strings.Contains(string(raw), "printer-07.lab") || strings.Contains(string(raw), "192.0.2") || strings.Contains(string(raw), "Facilities") {
			t.Error("inventory value in a notice", string(raw))
		}
		var n notice
		json.Unmarshal(raw, &n)
		mu.Lock()
		defer mu.Unlock()
		if down.Load() && len(got) >= 1 {
			w.WriteHeader(503)
			return
		}
		got = append(got, n)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(file, []byte(secret), 0600)
	h := Webhook{Name: "tickets-01", URL: srv.URL, SecretFile: file}
	from := b.histories()[0]
	send := func(want int, fails bool) {
		t.Helper()
		n, err := b.notify(context.Background(), h, http.DefaultClient, from)
		if n != want || (err != nil) != fails {
			t.Fatal(n, err)
		}
	}
	send(0, false) // records the starting point
	send(0, false)
	w := b.approved("printer-07-001", "07")
	down.Store(true)
	send(1, true)
	send(0, true)
	down.Store(false)
	b.do("netops", "apply", obj{"ID": w.Plan.ID, "Revision": w.Revision}, 200, nil)
	send(2, false)
	send(0, false)
	var kinds []string
	for i, n := range got {
		kinds = append(kinds, n.Kind)
		if n.ID != w.Plan.ID || n.Site != "bench" || i > 0 && n.Seq <= got[i-1].Seq {
			t.Fatal("wrong or unordered notice", got)
		}
	}
	if strings.Join(kinds, " ") != "proposed approved awaiting-observation" {
		t.Fatal(kinds)
	}
}

func TestValidationValues(t *testing.T) {
	b := newBench(t)
	b.Challenges = []ddi.ChallengeGrant{{User: "trstctl", Names: []string{"web.lab.test."}, Until: time.Now().Add(time.Hour)}}
	name := "_acme-challenge.web.lab.test."
	b.zones.Apply("lab.test.", nil, []standin.Set{{Name: name, Type: "TXT", TTL: 60, Values: []string{`"foreign"`}}})
	order := func(id, letter string) obj {
		return obj{"ID": id, "Host": "web.lab.test", "Value": strings.Repeat(letter, 43)}
	}
	var c ddi.Challenge
	b.do("trstctl", "challenge", order("order-0001", "a"), 200, &c)
	b.do("trstctl", "challenge", order("order-0001", "a"), 200, nil)
	b.do("trstctl", "challenge", order("order-0002", "b"), 200, nil)
	b.do("trstctl", "challenge", order("order-0003", "a"), 409, nil) // same value, other ID
	b.do("trstctl", "challenge", order("order-0001", "c"), 409, nil) // same ID, other value
	b.do("trstctl", "challenge", obj{"ID": "order-0009", "Host": "db.lab.test", "Value": strings.Repeat("d", 43)}, 403, nil)
	b.do("trstctl", "inventory", nil, 403, nil)
	if c.State != "published" || len(strings.Fields(b.values(name))) != 3 {
		t.Fatal(c, b.values(name))
	}
	b.cloud.Set(func(s *standin.Server) { s.After = func(string) bool { return true } }) // the reply is lost
	b.do("trstctl", "unchallenge", obj{"ID": "order-0001"}, 409, nil)
	b.cloud.Set(func(s *standin.Server) { s.After = nil })
	b.do("netops", "freeze", obj{"ID": "freeze-01", "From": stamp(0), "Until": stamp(time.Hour), "Reason": "Holiday"}, 200, nil)
	b.do("trstctl", "unchallenge", obj{"ID": "order-0001"}, 200, &c)
	b.do("trstctl", "challenge", order("order-0004", "e"), 409, nil)
	if c.State != "removed" || b.values(name) != `"`+strings.Repeat("b", 43)+`" "foreign"` {
		t.Fatal(c, b.values(name))
	}
	b.do("trstctl", "unchallenge", obj{"ID": "order-0099"}, 404, nil)
	b.do("netops", "unchallenge", obj{"ID": "order-0002"}, 200, nil)
	b.Challenges[0].Until = time.Now().Add(-time.Second)
	b.do("trstctl", "challenge", order("order-0005", "f"), 403, nil)
	var list []ddi.Challenge
	if b.do("trstctl", "challenges", nil, 200, &list); len(list) != 2 || b.values(name) != `"foreign"` {
		t.Fatal(list, b.values(name))
	}
}

func TestMetricsFromTheDatabase(t *testing.T) {
	b := newBench(t)
	b.approved("printer-07-001", "07")
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/metrics", nil)
	r.Header.Set("Authorization", "Bearer "+b.tokens["netops"])
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	site := `{tenant="demo",site="bench",view="internal"`
	for _, want := range []string{"zonectl_devices" + site + "} 1\n", "zonectl_pool_addresses" + site + "} 50\n", "zonectl_changes" + site + `,state="approved"} 1`, "zonectl_waiting" + site + `,role="operator"} 1`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Fatal(want, w.Body.String())
		}
	}
	if strings.Contains(w.Body.String(), "printer") || strings.Contains(w.Body.String(), "192.0.2") {
		t.Fatal("inventory value in metrics")
	}
}
