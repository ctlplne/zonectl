// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
)

const (
	scaleSites   = 64
	scaleDevices = 200
	scaleChanges = 500
	scaleToken   = "synthetic-operator-token-for-all-sites-00"
)

// scaleSite stores one site of the declared size.
func scaleSite(t *testing.T, pool *pgxpool.Pool, n int, now time.Time) *Server {
	t.Helper()
	ctx := context.Background()
	scope := ddi.Scope{Tenant: "demo", Site: fmt.Sprintf("site-%02d", n), Domain: fmt.Sprintf("d%02d", n), View: "internal", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7}
	s := &Server{Users: []User{{"ops", "operator", digest(scaleToken)}}, Provider: provider.Config{Scope: scope}, DB: store.DB{Scope: scope, Pool: pool}}
	snap := ddi.Snapshot{Scope: scope, Network: ddi.DHCP{Prefix: scope.Prefix, Pools: []string{"192.0.2.210 - 192.0.2.250"}, Leases: []ddi.Lease{}}}
	for _, name := range []string{"PowerDNS " + scope.Zone, "PowerDNS " + scope.Reverse, "Kea subnet", "Kea leases"} {
		snap.Sources = append(snap.Sources, ddi.Source{System: name, Location: scope.Site + "/internal", Observed: now, Expires: now.Add(30 * time.Second)})
	}
	for i := 1; i <= scaleDevices; i++ {
		a := ddi.Assignment{Address: fmt.Sprintf("192.0.2.%d", i), Name: fmt.Sprintf("host-%03d.lab.test.", i), Device: fmt.Sprintf("02:00:00:00:%02x:%02x", n, i), Owner: "Facilities"}
		snap.Plan = append(snap.Plan, a)
		snap.Network.Reservations = append(snap.Network.Reservations, a)
		snap.Network.Leases = append(snap.Network.Leases, ddi.Lease{Address: a.Address, Device: a.Device, Start: now.Unix(), End: now.Unix() + 3600})
		snap.Records = append(snap.Records, ddi.Record{Zone: scope.Zone, Name: a.Name, Type: "A", TTL: 20, Values: []string{a.Address}, ManagedType: true}, ddi.Record{Zone: scope.Reverse, Name: fmt.Sprintf("%d.%s", i, scope.Reverse), Type: "PTR", TTL: 20, Values: []string{a.Name}, ManagedType: true})
	}
	plan := ddi.Plan{Rules: 2, ID: "ID", Requester: "developer", Reason: "scale", RetireOn: "2099-01-01", Scope: scope, Claim: ddi.Assignment{Address: "192.0.2.1", Name: "host.lab.test.", Device: "02:00:00:00:00:01", Owner: "Facilities"},
		Steps: []ddi.Step{{Provider: "IPAM"}, {Provider: "Kea"}, {Provider: "PowerDNS"}, {Provider: "PowerDNS"}}, Prerequisites: strings.Repeat("0", 64)}
	raw, _ := json.Marshal(plan)
	if err := s.DB.Do(ctx, true, func(tx *store.Tx) error {
		// Finished changes hold no claim, so their number is not limited by the /24.
		if _, err := tx.Exec(ctx, `INSERT INTO zonectl.work(tenant,scope,id,revision,state,plan)
 SELECT $1,$2,'change-'||lpad(i::text,5,'0'),md5(i::text)||md5(i::text),'retired',jsonb_set($3::jsonb,'{ID}',to_jsonb('change-'||lpad(i::text,5,'0'))) FROM generate_series(1,$4::int) i`, tx.Tenant, tx.Key, string(raw), scaleChanges); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body)
 SELECT $1,$2,'ops',k,k||'/'||i,jsonb_build_object('ID','change-'||lpad(i::text,5,'0'),'State',k,'Plan',$3::jsonb)
 FROM generate_series(1,$4::int) i, unnest(ARRAY['proposed','approved','dispatch','accepted','readback','publishing-A','publishing-PTR','awaiting-observation','observation','verified','on-hold','retired']) k`, tx.Tenant, tx.Key, string(raw), scaleChanges); err != nil {
			return err
		}
		return tx.Append("ops", "refresh", "refresh", snap)
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// Run with make scale-test. Targets are in the qualification records and were
// declared before the first run. The test reports every figure and fails on a miss.
func TestScaleControlPlane(t *testing.T) {
	ctx := context.Background()
	pool := postgres(t)
	const who = scaleToken
	now := time.Now().UTC()
	var servers []*Server
	begin := time.Now()
	for n := range scaleSites {
		servers = append(servers, scaleSite(t, pool, n, now))
	}
	if _, err := pool.Exec(ctx, "ANALYZE"); err != nil {
		t.Log("analyze:", err)
	}
	e, err := newEstate(servers)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded %d sites, %d changes and %d events in %.1f s", scaleSites, scaleSites*scaleChanges, scaleSites*scaleChanges*12, time.Since(begin).Seconds())
	paths := []struct {
		path   string
		weight int
		all    bool
	}{{"inventory", 25, false}, {"changes", 25, false}, {"search?q=host-1", 20, false}, {"windows", 15, false}, {"overview", 5, true}, {"find?q=192.0.2.77", 5, true}, {"metrics", 5, true}}
	var deck []int
	for i, p := range paths {
		for range p.weight {
			deck = append(deck, i)
		}
	}
	if os.Getenv("ZONECTL_SCALE_EXPLAIN") != "" {
		s := servers[3]
		for _, q := range []string{
			"SELECT body FROM zonectl.events WHERE kind='refresh' ORDER BY seq DESC LIMIT 1",
			"SELECT kind,actor,occurred,body FROM zonectl.events WHERE kind IN ('freeze','unfreeze','scheduled','unscheduled','schedule-run','schedule-result') ORDER BY seq",
		} {
			s.DB.Do(ctx, false, func(tx *store.Tx) error {
				rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, COSTS OFF, BUFFERS) "+q)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var line string
					rows.Scan(&line)
					t.Log(line)
				}
				return rows.Err()
			})
		}
		one := entry(e.sites[3], servers[3].Users[0])
		time1 := func(name string, f func()) {
			start := time.Now()
			for range 20 {
				f()
			}
			t.Log(name, time.Since(start)/20)
		}
		time1("empty transaction", func() { s.DB.Do(ctx, false, func(*store.Tx) error { return nil }) })
		time1("latest snapshot", func() {
			s.DB.Do(ctx, false, func(tx *store.Tx) error { var x ddi.Snapshot; return tx.Latest("refresh", &x) })
		})
		var snap ddi.Snapshot
		s.DB.Do(ctx, false, func(tx *store.Tx) error { return tx.Latest("refresh", &snap) })
		time1("findings", func() { snap.Findings(now) })
		time1("windows", func() {
			s.DB.Do(ctx, false, func(tx *store.Tx) error { _, _, err := tx.Windows(); return err })
		})
		time1("whole summary", func() { s.summary(ctx, one, now, nil) })
		time1("search", func() { s.search(ctx, "192.0.2.77") })
		return
	}
	missed := false
	load := func(name string, readers int, length time.Duration) {
		var mu sync.Mutex
		took := map[string][]time.Duration{}
		failed := 0
		var peak uint64
		until := time.Now().Add(length)
		var wait sync.WaitGroup
		for range readers {
			wait.Go(func() {
				for time.Now().Before(until) {
					p := paths[deck[rand.IntN(len(deck))]]
					r := httptest.NewRequest("GET", "http://"+endpoint+"/v1/"+p.path, nil)
					r.Header.Set("Authorization", "Bearer "+who)
					if !p.all {
						r.Header.Set("Zonectl-Site", e.sites[rand.IntN(len(e.sites))].id)
					}
					w := httptest.NewRecorder()
					start := time.Now()
					e.serve(&recorder{ResponseWriter: w}, r)
					d := time.Since(start)
					body := w.Body.String()
					mu.Lock()
					key, _, _ := strings.Cut(p.path, "?")
					took[key] = append(took[key], d)
					if w.Code != 200 || strings.Contains(body, unreadable) {
						failed++
					}
					mu.Unlock()
				}
			})
		}
		done := make(chan struct{})
		watched := make(chan struct{})
		go func() {
			defer close(watched)
			for {
				select {
				case <-done:
					return
				case <-time.After(500 * time.Millisecond):
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					mu.Lock()
					peak = max(peak, m.Sys)
					mu.Unlock()
				}
			}
		}()
		wait.Wait()
		close(done)
		<-watched
		total := 0
		for _, p := range paths {
			key, _, _ := strings.Cut(p.path, "?")
			d := took[key]
			slices.Sort(d)
			total += len(d)
			if len(d) == 0 {
				t.Errorf("%s: no %s requests finished", name, key)
				continue
			}
			at := func(q float64) time.Duration { return d[min(int(float64(len(d))*q), len(d)-1)] }
			p95, p99 := 500*time.Millisecond, time.Second
			if p.all {
				p95, p99 = 2*time.Second, 4*time.Second
			}
			verdict := "met"
			if at(.95) > p95 || at(.99) > p99 {
				verdict, missed = "MISSED", true
			}
			t.Logf("%s %-9s n=%-6d p50=%-8s p95=%-8s p99=%-8s max=%-8s %s", name, key, len(d), at(.5).Round(time.Millisecond), at(.95).Round(time.Millisecond), at(.99).Round(time.Millisecond), d[len(d)-1].Round(time.Millisecond), verdict)
		}
		t.Logf("%s %d readers, %.0f requests/s, %d errors, %d MiB memory", name, readers, float64(total)/length.Seconds(), failed, peak>>20)
		if failed > 0 || peak > 1<<30 {
			missed = true
		}
	}
	length := 60 * time.Second
	if os.Getenv("ZONECTL_SCALE_QUICK") != "" {
		length = 5 * time.Second
	}
	load("normal", 20, length)
	load("peak", 60, length)
	start := time.Now()
	for _, s := range servers {
		if err := s.runDue(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	pass := time.Since(start)
	t.Logf("scheduler pass over %d sites: %s", scaleSites, pass.Round(time.Millisecond))
	var size string
	pool.QueryRow(ctx, "SELECT pg_size_pretty(pg_database_size(current_database()))").Scan(&size)
	t.Logf("database size %s", size)
	if pass > 2500*time.Millisecond {
		missed = true
	}
	if missed {
		t.Fatal("a declared target was missed")
	}
}

// The history of a site grows with every saved observation. The target was declared
// before the first run.
func TestScaleControlPlaneHistory(t *testing.T) {
	pool := postgres(t)
	s := scaleSite(t, pool, 0, time.Now().UTC())
	const saved = 365
	if err := s.DB.Do(t.Context(), true, func(tx *store.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO zonectl.events(tenant,scope,actor,kind,request,body)
 SELECT tenant,scope,actor,kind,'refresh/'||i,body FROM zonectl.events, generate_series(2,$1::int) i WHERE kind='refresh'`, saved)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e, err := newEstate([]*Server{s})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = endpoint
		e.ServeHTTP(w, r)
	}))
	defer web.Close()
	r, _ := http.NewRequest("GET", web.URL+"/v1/history", nil)
	r.Header.Set("Authorization", "Bearer "+scaleToken)
	// Check the download outside the timed interval. Decoding it in the
	// reader would charge the reader's memory to the server.
	file, err := os.CreateTemp(t.TempDir(), "history-")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	memory := func() uint64 { var m runtime.MemStats; runtime.ReadMemStats(&m); return m.HeapInuse + m.StackInuse }
	runtime.GC()
	before, peak := memory(), uint64(0)
	done, watched := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
				peak = max(peak, memory())
			}
		}
	}()
	start := time.Now()
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		close(done)
		<-watched
		t.Fatal(err)
	}
	defer resp.Body.Close()
	size, err := io.Copy(file, resp.Body)
	took := time.Since(start)
	close(done)
	<-watched
	more := max(peak, before) - before
	t.Logf("history of one site: %d saved observations, %d changes, %d MiB in %s with %.3f MiB more memory", saved, scaleChanges, size>>20, took.Round(time.Millisecond), float64(more)/(1<<20))
	if err != nil || resp.StatusCode != 200 || size < 10<<20 {
		t.Fatal("the history is not complete", resp.StatusCode, size, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(file)
	if delim, err := dec.Token(); err != nil || delim != json.Delim('[') {
		t.Fatal("expected a history array", err)
	}
	// This fixture has its own empty database. Every event number belongs to it.
	var rows, refreshes int
	for dec.More() {
		var event store.Event
		rows++
		if err := dec.Decode(&event); err != nil || event.Seq != int64(rows) {
			t.Fatal("missing or unordered event", rows, event.Seq, err)
		}
		if event.Kind == "refresh" {
			refreshes++
		}
	}
	if delim, err := dec.Token(); err != nil || delim != json.Delim(']') || dec.Decode(new(any)) != io.EOF ||
		rows != scaleChanges*12+saved || refreshes != saved {
		t.Fatal("incomplete history", rows, refreshes, err)
	}
	t.Logf("checked all %d events in order, including %d saved observations", rows, refreshes)
	// Whoever opens a change reads its events. The target is that of any other look at
	// one site, and the old observations must not matter.
	var reads []time.Duration
	for i := range 100 {
		r := httptest.NewRequest("GET", fmt.Sprintf("http://%s/v1/evidence?id=change-%05d", endpoint, i+1), nil)
		r.Header.Set("Authorization", "Bearer "+scaleToken)
		w := httptest.NewRecorder()
		start := time.Now()
		e.ServeHTTP(w, r)
		reads = append(reads, time.Since(start))
		if w.Code != 200 || strings.Count(w.Body.String(), `"Kind"`) != 12 {
			t.Fatal("not all events of a change", w.Code, w.Body)
		}
	}
	slices.Sort(reads)
	t.Logf("events of one change: p50=%s p95=%s p99=%s", reads[50].Round(time.Millisecond), reads[95].Round(time.Millisecond), reads[99].Round(time.Millisecond))
	if took > 30*time.Second || more > 64<<20 || reads[95] > 500*time.Millisecond || reads[99] > time.Second {
		t.Fatal("a declared target was missed")
	}
}
