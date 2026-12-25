// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/store"
)

// admin runs SQL as the bootstrap administrator.
func admin(t *testing.T, pool *pgxpool.Pool, sql string) string {
	t.Helper()
	cmd := exec.Command("psql", "-qXAt", "-v", "ON_ERROR_STOP=1", "-h", pool.Config().ConnConfig.Host, "-U", "postgres", "-d", "postgres")
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// login connects as another database user, like a worker does.
func login(t *testing.T, pool *pgxpool.Pool, user string) *pgxpool.Pool {
	t.Helper()
	conf := pool.Config().Copy()
	conf.ConnConfig.User = user
	conf.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE zonectl_runtime")
		return err
	}
	out, err := pgxpool.NewWithConfig(t.Context(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.Close)
	return out
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no ", what)
}

func TestSiteWorkers(t *testing.T) {
	b := newBench(t)
	pool := b.DB.Pool
	admin(t, pool, store.Update) // safe to repeat
	sql, err := store.WorkerLogin(b.Provider.Scope, "worker_bench")
	if err != nil {
		t.Fatal(err)
	}
	admin(t, pool, sql)
	for _, bad := range []string{"", "a", "zonectl_runtime", "x; DROP", "pg_site", "Upper"} {
		if _, err := store.WorkerLogin(b.Provider.Scope, bad); err == nil {
			t.Error("accepted login", bad)
		}
	}

	// The worker has the providers. Management has only the database.
	site := *b.Server
	site.DB = store.DB{Scope: b.Provider.Scope, Pool: login(t, pool, "worker_bench")}
	b.Remote, b.DB.Remote = true, true
	b.Provider.Socket, b.Provider.Cloud = "/nonexistent", nil
	start := func(s Server, name string) (stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { s.keep(ctx, name, 20*time.Millisecond); close(done) }()
		return func() { cancel(); <-done }
	}
	present := func() (ok bool) {
		b.DB.Do(t.Context(), false, func(tx *store.Tx) (e error) { ok, e = tx.Worker(); return e })
		return ok
	}
	jobs := func() string { return admin(t, pool, "SELECT count(*) FROM zonectl.jobs") }

	if out := b.do("developer", "request", obj{"ID": "printer-07-001", "Request": obj{"Name": "printer-07.lab.test", "Device": "02:00:00:00:00:07", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}}, 503, nil); !strings.Contains(out, "not connected") || jobs() != "0" {
		t.Fatal(out, jobs())
	}
	b.do("netops", "changes", nil, 200, nil) // saved data needs no worker

	stopA := start(site, "worker-a")
	waitFor(t, "worker", present)
	w := b.approved("printer-07-001", "07")
	decision := obj{"ID": w.Plan.ID, "Revision": w.Revision}
	b.do("developer", "apply", decision, 403, nil) // the site checks roles as well
	b.do("netops", "apply", decision, 200, &w)
	if w.State != "awaiting-observation" || b.values("printer-07.lab.test.") != "192.0.2.50" || jobs() != "0" {
		t.Fatal(w.State, jobs())
	}
	if h := b.do("netops", "history", nil, 200, nil); !strings.Contains(h, `"Actor":"netops","Kind":"dispatch"`) {
		t.Fatal("the change is not recorded under the operator's name")
	}

	// A second worker stands by and cannot act beside the first one.
	if _, err := site.DB.Acquire(t.Context(), "worker-b"); !errors.Is(err, store.ErrFenced) {
		t.Fatal("two workers for one site", err)
	}
	// Management that still thinks it owns the servers must not act either.
	own := site
	direct := &bench{t: t, Server: &own, tokens: b.tokens}
	direct.DB = store.DB{Scope: b.Provider.Scope, Pool: pool, Leases: true}
	if out := direct.do("netops", "apply", decision, 503, nil); !strings.Contains(out, "worker holds this site") {
		t.Fatal(out)
	}
	if err := direct.runDue(t.Context(), time.Now()); err == nil {
		t.Fatal("a second scheduler ran beside the worker")
	}
	stopB := start(site, "worker-b")
	stopA()
	waitFor(t, "replacement", present)
	if admin(t, pool, "SELECT holder||fence FROM zonectl.site_lease") != "worker-b2" {
		t.Fatal(admin(t, pool, "SELECT holder||fence FROM zonectl.site_lease"))
	}
	b.approved("printer-08-001", "08")
	stopB()

	// A worker that lost its lease can neither record nor finish anything.
	old := site.DB
	if old.Lease, err = old.Acquire(t.Context(), "stalled"); err != nil {
		t.Fatal(err)
	}
	put := func(id, who, role, method, target, body string) {
		t.Helper()
		if err := b.DB.Do(t.Context(), true, func(tx *store.Tx) error {
			return tx.Submit(store.Job{ID: id, Actor: who, Role: role, Method: method, Target: target, Body: []byte(body)}, time.Minute)
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("job-1", "netops", "operator", "GET", "/v1/device?id=printer-07-001", "")
	var job store.Job
	if err := old.Do(t.Context(), true, func(tx *store.Tx) (e error) { job, _, e = tx.Take(old.Lease.Fence); return e }); err != nil || job.ID != "job-1" {
		t.Fatal(job, err)
	}
	admin(t, pool, "UPDATE zonectl.site_lease SET until=now()-interval '1 second'")
	for name, f := range map[string]func(*store.Tx) error{
		"event":  func(tx *store.Tx) error { return tx.Append("netops", "dispatch", rand.Text(), obj{"ID": "late"}) },
		"answer": func(tx *store.Tx) error { return tx.Finish("job-1", old.Lease.Fence, 200, nil) },
	} {
		if err := old.Do(t.Context(), true, f); !errors.Is(err, store.ErrFenced) {
			t.Fatal("a stalled worker stored an", name, err)
		}
	}
	stopC := start(site, "worker-c") // it repeats the unfinished job
	waitFor(t, "repeated job", func() bool {
		return admin(t, pool, "SELECT code FROM zonectl.jobs WHERE id='job-1'") == "200"
	})
	// Only listed operations run at a site, whatever is in the queue.
	put("job-2", "netops", "operator", "POST", "/v1/freeze", `{"ID":"freeze-01"}`)
	put("job-3", "netops", "operator", "GET", "/v1/history", "")
	put("job-4", "prometheus", monitorRole, "GET", "/v1/export", "")
	waitFor(t, "refusals", func() bool {
		return admin(t, pool, "SELECT string_agg(code::text,',' ORDER BY id) FROM zonectl.jobs WHERE id>'job-1'") == "400,400,403"
	})
	stopC()

	// A worker of an earlier release does not know every operation.
	earlier := site.DB
	if earlier.Lease, err = earlier.Acquire(t.Context(), "earlier"); err != nil {
		t.Fatal(err)
	}
	refused := make(chan bool)
	go func() {
		for ok := false; !ok && t.Context().Err() == nil; time.Sleep(20 * time.Millisecond) {
			earlier.Do(t.Context(), true, func(tx *store.Tx) (e error) {
				var job store.Job
				if job, ok, e = tx.Take(earlier.Lease.Fence); e == nil && ok {
					e = tx.Finish(job.ID, earlier.Lease.Fence, 400, []byte("\"This operation does not run at the site.\"\n"))
				}
				return e
			})
		}
		close(refused)
	}()
	if out := b.do("netops", "explain?name=printer-07.lab.test", nil, 409, nil); !strings.Contains(out, "Update the worker") {
		t.Fatal(out)
	}
	<-refused

	// Work that nobody started disappears, and the queue has a limit.
	admin(t, pool, "DELETE FROM zonectl.jobs; UPDATE zonectl.site_lease SET until=now()+interval '1 hour'")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	b.t.Run("abandoned", func(t *testing.T) {
		r, rec := request("POST", "/v1/apply", b.tokens["netops"], `{"ID":"printer-08-001"}`)
		b.ServeHTTP(rec, r.WithContext(ctx))
		if rec.Code != 503 || !strings.Contains(rec.Body.String(), "Nothing was changed") || jobs() != "0" {
			t.Fatal(rec.Code, rec.Body, jobs())
		}
	})
	for range 100 {
		put(rand.Text(), "netops", "operator", "GET", "/v1/export", "")
	}
	if out := b.do("netops", "export", nil, 503, nil); !strings.Contains(out, "Too many") {
		t.Fatal(out)
	}
	admin(t, pool, "UPDATE zonectl.jobs SET expires=now()-interval '1 hour'")
	put("fresh", "netops", "operator", "GET", "/v1/export", "")
	if jobs() != "1" {
		t.Fatal("old work stays in the queue", jobs())
	}
}

// A history grows with every saved observation. The export of a remote site must
// stay complete then, and an answer that a worker cannot send must be no success.
func TestExportOfARemoteSiteWithALongHistory(t *testing.T) {
	b := newBench(t)
	sql, err := store.WorkerLogin(b.Provider.Scope, "worker_bench")
	if err != nil {
		t.Fatal(err)
	}
	admin(t, b.DB.Pool, sql)
	b.approved("printer-07-001", "07")
	for range 100 {
		if err := b.DB.Do(t.Context(), true, func(tx *store.Tx) error {
			return tx.Append("netops", "readback", rand.Text(), obj{"ID": "older", "Sources": strings.Repeat("<0>", 5000)})
		}); err != nil {
			t.Fatal(err)
		}
	}
	defer func(n int) { maxAnswer = n }(maxAnswer)
	maxAnswer = 1 << 20
	site := *b.Server
	site.DB = store.DB{Scope: b.Provider.Scope, Pool: login(t, b.DB.Pool, "worker_bench")}
	b.Remote, b.DB.Remote = true, true
	b.Provider.Socket, b.Provider.Cloud = "/nonexistent", nil
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { site.keep(ctx, "worker-a", 20*time.Millisecond); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "worker", func() (ok bool) {
		b.DB.Do(t.Context(), false, func(tx *store.Tx) (e error) { ok, e = tx.Worker(); return e })
		return ok
	})
	// Work goes on meanwhile. The history still has to end with this export, or no
	// verifier accepts it.
	busy, rest := context.WithCancel(t.Context())
	defer rest()
	go func() {
		for busy.Err() == nil {
			b.DB.Do(busy, true, func(tx *store.Tx) error { return tx.Append("netops", "readback", rand.Text(), obj{"ID": "later"}) })
		}
	}()
	var out Bundle
	raw := b.do("netops", "export", nil, 200, &out)
	rest()
	if len(raw) < 2*maxAnswer || len(out.History) < 103 || out.Last != 0 || len(out.Ownership) != 1 || len(out.Inventory.Records) == 0 || len(out.Settings) == 0 {
		t.Fatal("the export is not complete", len(raw), len(out.History), out.Last, len(out.Ownership), len(out.Inventory.Records))
	}
	if end := out.History[len(out.History)-1]; end.Kind != "export" || !strings.Contains(string(end.Body), ddi.Fingerprint(out.Inventory)) {
		t.Fatal("the history does not end with this export", end.Kind, string(end.Body))
	}
	b.do("developer", "export", nil, 403, nil)
	out = Bundle{}
	if b.do("netops", "export?history=no", nil, 200, &out); len(out.History) != 0 || out.Last == 0 || len(out.Ownership) != 1 {
		t.Fatal(len(out.History), out.Last, len(out.Ownership))
	}

	// The worker says so if an answer does not fit. One of an earlier release sent
	// nothing and called that a success.
	maxAnswer = 1000
	contains(t, b.do("netops", "export", nil, 503, nil), "its answer is larger than a worker can send")
	cancel()
	<-done
	earlier := site.DB
	if earlier.Lease, err = earlier.Acquire(t.Context(), "earlier"); err != nil {
		t.Fatal(err)
	}
	go func() {
		for ok := false; !ok && t.Context().Err() == nil; time.Sleep(20 * time.Millisecond) {
			earlier.Do(t.Context(), true, func(tx *store.Tx) (e error) {
				var job store.Job
				if job, ok, e = tx.Take(earlier.Lease.Fence); e == nil && ok {
					e = tx.Finish(job.ID, earlier.Lease.Fence, 200, nil)
				}
				return e
			})
		}
	}()
	contains(t, b.do("netops", "export", nil, 503, nil), "The worker is older than management. Update it.")
}

func TestWorkerLoginReachesOneSite(t *testing.T) {
	b := newBench(t)
	pool := b.DB.Pool
	other := b.Provider.Scope
	other.Tenant = "rival"
	secret := func(tx *store.Tx) error { return tx.Append("ops", "refresh", rand.Text(), obj{"Secret": "rival data"}) }
	if err := (store.DB{Scope: other, Pool: pool}).Do(t.Context(), true, secret); err != nil {
		t.Fatal(err)
	}
	for scope, name := range map[string]string{"demo": "worker_demo", "rival": "worker_rival"} {
		s := b.Provider.Scope
		s.Tenant = scope
		sql, _ := store.WorkerLogin(s, name)
		admin(t, pool, sql)
	}
	stolen := login(t, pool, "worker_demo")
	count := func(p *pgxpool.Pool, tenant string) (n int) {
		s := b.Provider.Scope
		s.Tenant = tenant
		if err := (store.DB{Scope: s, Pool: p}).Do(t.Context(), false, func(tx *store.Tx) error {
			return tx.QueryRow(t.Context(), "SELECT count(*) FROM zonectl.events").Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(pool, "rival") != 1 || count(stolen, "rival") != 0 || count(stolen, "demo") != 1 {
		t.Fatal("wrong isolation", count(pool, "rival"), count(stolen, "rival"), count(stolen, "demo"))
	}
	rival := store.DB{Scope: other, Pool: stolen}
	if err := rival.Do(t.Context(), true, secret); err == nil {
		t.Fatal("wrote into another tenant")
	}
	if _, err := rival.Acquire(t.Context(), "x"); err == nil {
		t.Fatal("took another tenant's site")
	}
	if err := rival.Do(t.Context(), true, func(tx *store.Tx) error { return tx.Submit(store.Job{ID: "x"}, time.Minute) }); err == nil {
		t.Fatal("queued work for another tenant")
	}
	// It cannot hold addresses of a neighbour in the same routing domain, nor
	// find out which of them are in use there.
	hold := func(p *pgxpool.Pool, s ddi.Scope, domain, address, device string) error {
		return (store.DB{Scope: s, Pool: p}).Do(t.Context(), true, func(tx *store.Tx) error {
			_, err := tx.Exec(t.Context(), "INSERT INTO zonectl.claims (tenant,domain,scope,address,name,device,change_id) VALUES ($1,$2,$3,$4,$5,$5,$5)", tx.Tenant, domain, tx.Key, address, device)
			return err
		})
	}
	near := b.Provider.Scope
	near.Site, near.Prefix, near.Zone, near.Reverse, near.SubnetID = "annex", "198.18.7.0/24", "annex.test.", "7.18.198.in-addr.arpa.", 8
	if err := hold(pool, near, "office", "198.18.7.50", "theirs"); err != nil {
		t.Fatal(err)
	}
	// Of devices at other sites it learns only the names in the zone that it shares
	// with them.
	hall, guest := near, near
	hall.Site, hall.Prefix, hall.Zone, hall.Reverse, hall.SubnetID = "hall", "198.18.9.0/24", b.Provider.Scope.Zone, "9.18.198.in-addr.arpa.", 9
	guest.Site, guest.Prefix, guest.Zone, guest.Reverse, guest.SubnetID, guest.View = "lobby", "198.18.10.0/24", b.Provider.Scope.Zone, "10.18.198.in-addr.arpa.", 10, "guest"
	if err := errors.Join(hold(pool, hall, "office", "198.18.9.50", "shared"), hold(pool, guest, "office", "198.18.10.50", "elsewhere")); err != nil {
		t.Fatal(err)
	}
	others := func(p *pgxpool.Pool, s ddi.Scope) (names []string) {
		if err := (store.DB{Scope: s, Pool: p}).Do(t.Context(), false, func(tx *store.Tx) error {
			list, err := tx.OtherDevices()
			for _, d := range list {
				names = append(names, d.Name+" "+d.Address+" "+d.Site)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return names
	}
	for name, x := range map[string]struct {
		pool *pgxpool.Pool
		at   ddi.Scope
		want []string
	}{
		"management": {pool, b.Provider.Scope, []string{"shared 198.18.9.50 hall"}}, "its own site": {stolen, b.Provider.Scope, []string{"shared 198.18.9.50 hall"}},
		"a neighbour": {stolen, near, nil}, "a neighbour in the zone": {stolen, hall, nil}, "another tenant": {stolen, other, nil}, "management at the other zone": {pool, near, nil},
	} {
		if got := others(x.pool, x.at); !slices.Equal(got, x.want) {
			t.Error(name, got)
		}
	}
	for _, x := range [][2]string{{"office", "198.18.7.50"}, {"office", "198.18.7.51"}, {"lab", "192.0.2.51"}} {
		if err := hold(stolen, b.Provider.Scope, x[0], x[1], "mine"); err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Error("a claim outside the site", x, err)
		}
	}
	if err := hold(stolen, b.Provider.Scope, "office", "192.0.2.51", "mine"); err != nil {
		t.Fatal(err)
	}
	// A login without a site reaches nothing, whether its row was forgotten or
	// deleted before the login.
	admin(t, pool, "CREATE ROLE worker_lost LOGIN NOINHERIT; GRANT zonectl_runtime TO worker_lost")
	lost := login(t, pool, "worker_lost")
	if count(lost, "demo") != 0 || count(lost, "rival") != 0 || others(lost, b.Provider.Scope) != nil {
		t.Fatal("a login without a site sees", count(lost, "demo"), count(lost, "rival"))
	}
	if err := (store.DB{Scope: other, Pool: lost}).Do(t.Context(), true, secret); err == nil {
		t.Fatal("a login without a site wrote")
	}
	for name, x := range map[string]struct {
		db   store.DB
		want error
	}{
		"management": {store.DB{Scope: b.Provider.Scope, Pool: pool}, nil}, "worker": {store.DB{Scope: b.Provider.Scope, Pool: stolen}, nil},
		"other site": {store.DB{Scope: other, Pool: stolen}, store.ErrLogin}, "no site": {store.DB{Scope: b.Provider.Scope, Pool: lost}, store.ErrLogin},
	} {
		if err := x.db.Registered(t.Context()); !errors.Is(err, x.want) {
			t.Error(name, err)
		}
	}
	conn, err := stolen.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	var seen int
	conn.QueryRow(t.Context(), "SELECT count(*) FROM zonectl.worker_logins").Scan(&seen)
	if seen != 1 {
		t.Fatal("sees other logins", seen)
	}
	for _, sql := range []string{"DELETE FROM zonectl.worker_logins", "UPDATE zonectl.worker_logins SET tenant='rival'", "INSERT INTO zonectl.worker_logins VALUES ('x','rival','x',1)", "SET ROLE postgres", "SET SESSION AUTHORIZATION postgres",
		"DROP POLICY worker_guard ON zonectl.events", "ALTER TABLE zonectl.events DISABLE ROW LEVEL SECURITY"} {
		if _, err := conn.Exec(t.Context(), sql); err == nil {
			t.Error("allowed", sql)
		}
	}
	// A session that could return to an administrator role is refused.
	if err := (store.DB{Scope: b.Provider.Scope, Pool: login(t, pool, "postgres")}).Do(t.Context(), false, func(*store.Tx) error { return nil }); err == nil {
		t.Fatal("accepted a superuser session")
	}
	// Taking the row away ends the access at once, also on open connections.
	admin(t, pool, "DELETE FROM zonectl.worker_logins WHERE login='worker_demo'")
	if count(stolen, "demo") != 0 {
		t.Fatal("a removed worker still sees its site")
	}
	admin(t, pool, "DROP ROLE worker_demo")
	if err := (store.DB{Scope: b.Provider.Scope, Pool: stolen}).Do(t.Context(), true, secret); err == nil {
		t.Fatal("a dropped login wrote")
	}
	// A database without the new tables keeps working for direct sites.
	admin(t, pool, "DROP TABLE zonectl.jobs, zonectl.site_lease; DROP TABLE zonectl.worker_logins CASCADE")
	b.do("netops", "changes", nil, 200, nil)
	admin(t, pool, "DROP FUNCTION zonectl.other_devices()")
	// Nobody changes records while devices of other sites cannot be told apart.
	contains(t, b.do("netops", "records", nil, 503, nil), "Run zonectl update-sql of this release")
	if old, err := b.DB.Outdated(t.Context()); err != nil || !old {
		t.Fatal(old, err)
	}
	admin(t, pool, store.Update)
	if old, err := b.DB.Outdated(t.Context()); err != nil || old {
		t.Fatal(old, err)
	}
	if count(pool, "demo") != 1 {
		t.Fatal("the update lost data")
	}
}

func request(method, path, token, body string) (*http.Request, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(method, "http://"+endpoint+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	return r, httptest.NewRecorder()
}

// Two administrators can run the schema and its updates. The function that names
// the devices of other sites belongs to the first one, whoever updates it.
func TestUpdateByAnotherAdministrator(t *testing.T) {
	b := newBench(t)
	pool := b.DB.Pool
	hall := b.Provider.Scope
	hall.Site, hall.Prefix, hall.Reverse, hall.SubnetID = "hall", "198.18.9.0/24", "9.18.198.in-addr.arpa.", 9
	if err := (store.DB{Scope: hall, Pool: pool}).Do(t.Context(), true, func(tx *store.Tx) error {
		_, err := tx.Exec(t.Context(), "INSERT INTO zonectl.claims (tenant,domain,scope,address,name,device,change_id) VALUES ($1,'office',$2,'198.18.9.50','camera.lab.test.','x','x')", tx.Tenant, tx.Key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	admin(t, pool, `CREATE ROLE first_admin NOLOGIN; CREATE ROLE second_admin NOLOGIN; GRANT first_admin TO second_admin;
DO $$ DECLARE x record; BEGIN
 ALTER SCHEMA zonectl OWNER TO first_admin;
 FOR x IN SELECT c.oid::regclass AS name FROM pg_class c WHERE c.relnamespace='zonectl'::regnamespace AND c.relkind IN ('r','v') LOOP EXECUTE format('ALTER TABLE %s OWNER TO first_admin',x.name); END LOOP;
 FOR x IN SELECT p.oid::regprocedure AS name FROM pg_proc p WHERE p.pronamespace='zonectl'::regnamespace LOOP EXECUTE format('ALTER FUNCTION %s OWNER TO first_admin',x.name); END LOOP;
END $$;`)
	names := func() (n int) {
		if err := b.DB.Do(t.Context(), false, func(tx *store.Tx) error {
			list, err := tx.OtherDevices()
			n = len(list)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, who := range []string{"first_admin", "second_admin"} {
		admin(t, pool, "SET ROLE "+who+";\n"+store.Update)
		if n := names(); n != 1 {
			t.Fatal(who, "ran the update, and the devices of other sites are no longer protected", n)
		}
	}
}
