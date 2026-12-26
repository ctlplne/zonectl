// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/secret"
	"zonectl/internal/store"
	"zonectl/web"
)

// siteSlots bounds concurrent work per site. Provider reads hold a database
// connection, so one stalled site must not use them all.
const (
	siteSlots     = 3
	maxSites      = 64
	siteWait      = 20 * time.Second
	scheduleEvery = 5 * time.Second
)

// Estate serves several independent sites on one loopback listener. A token
// only ever reaches the sites that list its digest.
type Estate struct {
	heads   headReads
	sites   []*estateSite
	reads   chan struct{}
	compute chan struct{}
	ready   func(context.Context) error
	logins  *logins
}
type estateSite struct {
	*Server
	id    string
	slots chan struct{}
	// loading holds the people who load a long answer of this site now.
	loading sync.Map
}
type siteEntry struct {
	ID, Tenant, Site, Domain, View, Prefix, Zone, User, Role string
}

func siteID(s ddi.Scope) string { return ddi.Fingerprint(s)[:12] }

// loadServer reads one site. Management of a remote site has no use for the
// credential files of its servers, so only a program at the site checks them.
// The site's worker in turn needs no secret for sign-in or webhooks.
func loadServer(path string) (*Server, error) { return loadSite(path, false) }

func loadSite(path string, atSite bool) (*Server, error) {
	data, err := secret.ReadSettings(path)
	if err != nil {
		return nil, err
	}
	var s Server
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&s); err != nil {
		return nil, err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, errors.New("unexpected trailing configuration")
	}
	if err = s.Provider.Validate(); err != nil {
		return nil, err
	}
	// Refuse a grant that cannot work before anyone relies on it.
	if s.Execution != (provider.Grant{}) {
		if err = s.Provider.Manage(s.Execution); err != nil {
			return nil, err
		}
	}
	files := append(s.Provider.Secrets(), s.Execution.UpdateKeyFile)
	if s.Move != nil {
		if _, err = s.Move.Target(s.Provider); err != nil {
			return nil, fmt.Errorf("the next provider: %w", err)
		}
		if s.Move.Lock != "" {
			if _, err = s.Move.Writer(s.Provider); err != nil {
				return nil, fmt.Errorf("the next provider: %w", err)
			}
		}
		files = append(files, s.Move.Secrets()...)
	}
	if s.Watch != nil {
		if err := s.Watch.validate(); err != nil {
			return nil, err
		}
		s.watched = newWatched()
	}
	if atSite || !s.Remote {
		if err = secret.Check(files...); err != nil {
			return nil, err
		}
	}
	if len(s.Users) == 0 {
		return nil, errors.New("no operators configured")
	}
	seen := map[string]bool{}
	for _, u := range s.Users {
		switch u.Role {
		case "operator", "approver", "observer", "requester", monitorRole, validatorRole, probeRole:
		default:
			return nil, errors.New("invalid role")
		}
		_, digestErr := hex.DecodeString(u.Digest)
		if u.ID == "" || strings.Contains(u.ID, "#") || seen["id:"+u.ID] || len(u.Digest) != 64 || digestErr != nil || u.Digest != strings.ToLower(u.Digest) || seen[u.Digest] {
			return nil, errors.New("invalid or duplicate identity")
		}
		seen["id:"+u.ID] = true
		seen[u.Digest] = true
	}
	if s.Login != nil {
		if err = s.Login.validate(); err != nil {
			return nil, err
		}
		if !atSite {
			if err = secret.Check(s.Login.ClientSecretFile); err != nil {
				return nil, err
			}
		}
	}
	for _, x := range s.Templates {
		if err = x.Validate(); err != nil {
			return nil, err
		}
	}
	for _, id := range s.Emergency {
		if !seen["id:"+id] {
			return nil, errors.New("an emergency user needs an entry in Users")
		}
	}
	for _, g := range s.Challenges {
		if err = g.Validate(s.Provider.Scope, s.Provider.MoreNames()...); err != nil {
			return nil, err
		}
		if s.Execution == (provider.Grant{}) || !slices.ContainsFunc(s.Users, func(u User) bool { return u.ID == g.User && u.Role == validatorRole }) {
			return nil, errors.New("a challenge grant needs an update grant and a user with the validator role")
		}
	}
	if err = provider.ValidateDomains(s.Domains); err != nil {
		return nil, err
	}
	if s.Networks != "" && !networkPlanName.MatchString(s.Networks) {
		return nil, errors.New("Networks is a short name for the network plan, such as main")
	}
	hooks := map[string]bool{}
	for _, h := range s.Webhooks {
		if err = h.validate(); err != nil {
			return nil, err
		}
		if hooks[h.Name] {
			return nil, errors.New("webhook " + h.Name + " is configured twice")
		}
		hooks[h.Name] = true
		if atSite {
			continue
		}
		if err = secret.Check(h.SecretFile); err != nil {
			return nil, err
		}
		if _, err = h.secret(); err != nil {
			return nil, errors.New("webhook " + h.Name + " has no readable secret")
		}
	}
	if s.Tickets != nil {
		if err = s.Tickets.Validate(); err != nil {
			return nil, err
		}
		if hooks[s.Tickets.Name] {
			return nil, errors.New("a webhook and the ticket system have the same name")
		}
		if !atSite {
			if err = secret.Check(s.Tickets.CredentialFile); err != nil {
				return nil, err
			}
		}
	}
	return &s, nil
}

// newEstate checks the rules that no single site can check for itself.
func newEstate(servers []*Server) (*Estate, error) {
	if len(servers) == 0 || len(servers) > maxSites {
		return nil, fmt.Errorf("configure 1 to %d sites", maxSites)
	}
	e := &Estate{reads: make(chan struct{}, overviewReads), compute: make(chan struct{}, runtime.GOMAXPROCS(0)), logins: newLogins()}
	people := map[string][2]string{}
	locks := map[string]string{}
	owners := map[string]string{}
	planners := map[string]string{}
	for _, s := range servers {
		a := s.Provider.Scope
		p := netip.MustParsePrefix(a.Prefix)
		for i, other := range e.sites {
			b := other.Provider.Scope
			if e.sites[i].id == siteID(a) {
				return nil, fmt.Errorf("site %s is configured twice", a.Site)
			}
			// Two views of one subnet may be observed. Only one may change it.
			if a.Tenant == b.Tenant && a.Domain == b.Domain && p.Overlaps(netip.MustParsePrefix(b.Prefix)) && s.Execution.Exclusive && other.Execution.Exclusive {
				return nil, fmt.Errorf("sites %s and %s both change the same addresses", b.Site, a.Site)
			}
			// One site looks after a further zone. It could not know what another one
			// keeps there. Routing domains do not matter, because names are not addresses.
			if a.Tenant == b.Tenant && a.View == b.View {
				for _, pair := range [][2]*Server{{s, other.Server}, {other.Server, s}} {
					for _, zone := range pair[0].Provider.MoreNames() {
						if pair[1].Provider.Holds(zone) {
							return nil, fmt.Errorf("sites %s and %s both name the zone %s. Leave it out of Zones at one of them", b.Site, a.Site, strings.TrimSuffix(zone, "."))
						}
					}
				}
			}
		}
		for _, u := range s.Users {
			who := [2]string{a.Tenant, u.ID}
			if old, ok := people[u.Digest]; ok && old != who {
				return nil, errors.New("one token cannot serve two tenants or two people")
			}
			people[u.Digest] = who
		}
		if g := s.Execution; g != (provider.Grant{}) {
			// Kea replaces its whole configuration on a write.
			for _, socket := range []string{g.Socket, g.PeerSocket} {
				if old, ok := locks[socket]; ok && old != g.Lock {
					return nil, errors.New("sites that write to one Kea server must share its lock file")
				}
				if socket != "" {
					locks[socket] = g.Lock
				}
			}
		}
		if s.Login != nil {
			if old, ok := owners[s.Login.Name]; ok && old != a.Tenant {
				return nil, errors.New("one login cannot serve two tenants. Register a client for each")
			}
			owners[s.Login.Name] = a.Tenant
			if err := e.logins.add(*s.Login); err != nil {
				return nil, err
			}
		}
		if s.Networks != "" {
			if old, ok := planners[a.Tenant]; ok {
				return nil, fmt.Errorf("sites %s and %s both look after the network plan. Keep Networks at one of them", old, a.Site)
			}
			planners[a.Tenant] = a.Site
		}
		s.logins, s.estate = e.logins, e
		s.cache = new(siteCache)
		e.sites = append(e.sites, &estateSite{Server: s, id: siteID(a), slots: make(chan struct{}, siteSlots)})
	}
	return e, nil
}

var routeShape = regexp.MustCompile(`^/v1/[a-z0-9]{1,16}$`)

// recorder keeps the status for the request log.
type recorder struct {
	http.ResponseWriter
	status int
	site   string
	user   string
}

func (r *recorder) WriteHeader(code int) { r.status = code; r.ResponseWriter.WriteHeader(code) }

// Unwrap lets a long answer extend the time limit of its connection.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// turn is the place of a request among those of its site.
type turn struct {
	site *estateSite
	once sync.Once
}
type turnKey struct{}

// leave lets the next request of the site go on.
func (t *turn) leave() { t.once.Do(func() { <-t.site.slots }) }

// load begins a long answer. It can take minutes, so everyone gets one at a time.
// Nobody can take it away from others that way.
func load(r *http.Request, who string) (done func(), ok bool) {
	t, _ := r.Context().Value(turnKey{}).(*turn)
	if t == nil {
		return func() {}, true
	}
	if _, busy := t.site.loading.LoadOrStore(who, true); busy {
		return nil, false
	}
	return func() { t.site.loading.Delete(who) }, true
}

const loadingText = "You are loading an export or a history of this site already. Wait until that has ended."

// ServeHTTP logs one line for each API request. It never logs the query, body,
// token or any inventory value.
func (e *Estate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		e.serve(&recorder{ResponseWriter: w}, r)
		return
	}
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: 200}
	e.serve(rec, r)
	path := r.URL.Path
	if path == "/v1/ready" && rec.status == 200 {
		return
	}
	if !routeShape.MatchString(path) || len(r.Method) > 7 {
		path = "unknown"
	}
	slog.Info("request", "method", r.Method, "path", path, "status", rec.status, "ms", time.Since(start).Milliseconds(), "site", rec.site, "user", rec.user)
}

func (e *Estate) serve(w *recorder, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != endpoint {
		http.Error(w, "use the loopback address", 400)
		return
	}
	switch {
	case r.URL.Path == "/login":
		e.logins.start(w, r)
		return
	case r.URL.Path == "/callback":
		e.logins.callback(w, r)
		return
	case !strings.HasPrefix(r.URL.Path, "/v1/"):
		web.Serve(w, r)
		return
	}
	// Only the local process supervisor needs this one-bit status. Never
	// include a scope, a connection failure, or an inventory payload.
	if r.Method+" "+r.URL.Path == "GET /v1/ready" {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if e.ready == nil || e.ready(ctx) != nil {
			send(w, 503, "unavailable")
		} else {
			send(w, 200, "ready")
		}
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/logins":
		send(w, 200, e.loginNames())
		return
	case "POST /v1/session":
		e.openSession(w, r)
		return
	case "POST /v1/logout":
		e.closeSession(w, r)
		return
	}
	var allowed []*estateSite
	list := []siteEntry{}
	for _, s := range e.sites {
		if u, ok := s.user(r); ok {
			if e.breakGlass(r.Context(), s, u) != nil {
				send(w, 503, "Emergency access could not be recorded, so it was refused.")
				return
			}
			allowed = append(allowed, s)
			w.user = u.ID
			list = append(list, entry(s, u))
		}
	}
	if len(allowed) == 0 {
		send(w, 401, "Sign in with a valid token.")
		return
	}
	// A monitor token reads metrics and nothing else, not even on another site.
	// The tokens of validators and probes only find their site in the list.
	metrics := r.Method+" "+r.URL.Path == "GET /v1/metrics"
	cross := metrics || r.URL.Path == "/v1/overview" || r.URL.Path == "/v1/find"
	hidden := func(role string) bool {
		return role == monitorRole && !metrics || (role == validatorRole || role == probeRole) && cross
	}
	allowed = slices.DeleteFunc(allowed, func(s *estateSite) bool {
		u, _ := s.user(r)
		return hidden(u.Role)
	})
	list = slices.DeleteFunc(list, func(x siteEntry) bool { return hidden(x.Role) })
	if len(allowed) == 0 {
		send(w, 403, "This token cannot read that.")
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/metrics":
		e.metrics(w, r, allowed, list)
		return
	case "GET /v1/sites":
		send(w, 200, list)
		return
	case "GET /v1/overview", "GET /v1/find":
		e.crossSite(w, r, allowed, list)
		return
	}
	var site *estateSite
	switch want := r.Header.Values("Zonectl-Site"); {
	case len(want) == 0 && len(allowed) == 1:
		site = allowed[0]
	case len(want) == 0:
		send(w, 400, "This token serves several sites. Choose one from the site list.")
		return
	default:
		for _, s := range allowed {
			if len(want) == 1 && s.id == want[0] {
				site = s
			}
		}
	}
	// An unknown site and another tenant's site look the same.
	if site == nil {
		send(w, 404, "No such site for this token.")
		return
	}
	w.site = site.Provider.Scope.Site
	wait := time.NewTimer(siteWait)
	defer wait.Stop()
	select {
	case site.slots <- struct{}{}:
		t := &turn{site: site}
		defer t.leave()
		r = r.WithContext(context.WithValue(r.Context(), turnKey{}, t))
	case <-r.Context().Done():
		return
	case <-wait.C:
		send(w, 503, "This site is busy. Other sites are not affected.")
		return
	}
	site.Server.ServeHTTP(w, r)
}

// databaseProblem names the cause of a failed start. The driver's message holds
// the address, the login and the database, and never the password.
func databaseProblem(err error) error {
	return fmt.Errorf("cannot use the database. Check that it answers, that the login is right and that zonectl schema and zonectl update-sql ran: %w", err)
}

// databaseLimit leaves a fifth of the server's connections to backups,
// administrators and other programs.
func databaseLimit(ctx context.Context, conf *pgxpool.Config) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, conf.ConnConfig)
	if err != nil {
		return 0, err
	}
	defer conn.Close(ctx)
	var n int
	err = conn.QueryRow(ctx, "SELECT current_setting('max_connections')::int").Scan(&n)
	return n * 4 / 5, err
}

// warnOutdated reminds the administrator of a step that an upgrade needs.
func warnOutdated(ctx context.Context, db store.DB) {
	if old, err := db.Outdated(ctx); err == nil && old {
		slog.Warn("the database has the rules of an earlier release. Run zonectl update-sql of this release as the database administrator")
	}
}

// siteFiles lets one name stand for a folder. Each .json file in it is a site,
// so a further site needs no change of the service that starts zonectl.
func siteFiles(paths []string) ([]string, error) {
	var out []string
	for _, path := range paths {
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			out = append(out, path)
			continue
		}
		found, err := filepath.Glob(filepath.Join(path, "*.json"))
		if err != nil || len(found) == 0 {
			return nil, fmt.Errorf("%s holds no site configuration that ends in .json", path)
		}
		out = append(out, found...)
	}
	return out, nil
}

func loadServers(paths []string, atSite bool) ([]*Server, error) {
	paths, err := siteFiles(paths)
	if err != nil {
		return nil, err
	}
	var servers []*Server
	for _, path := range paths {
		s, err := loadSite(path, atSite)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		servers = append(servers, s)
	}
	return servers, nil
}

// databaseSetting returns the connection string. It can hold a password, so it
// may stand in a protected file in place of the environment.
func databaseSetting() (string, error) {
	text, file := os.Getenv("ZONECTL_DB"), os.Getenv("ZONECTL_DB_FILE")
	switch {
	case text != "" && file != "":
		return "", errors.New("set either ZONECTL_DB or ZONECTL_DB_FILE, not both")
	case file != "":
		raw, err := secret.Read(file)
		if err != nil {
			return "", fmt.Errorf("ZONECTL_DB_FILE: %w", err)
		}
		text = string(raw)
	}
	if text = strings.TrimSpace(text); text == "" {
		return "", errors.New("name the database in ZONECTL_DB, or the file that holds this setting in ZONECTL_DB_FILE")
	}
	return text, nil
}

// openPool connects with up to want connections, within what the database
// allows. An explicit pool_max_conns stays as the operator set it.
func openPool(ctx context.Context, want int) (*pgxpool.Pool, error) {
	connection, err := databaseSetting()
	if err != nil {
		return nil, err
	}
	conf, err := pgxpool.ParseConfig(connection)
	if err != nil {
		return nil, errors.New("invalid database config")
	}
	// A worker logs in with its own name, which the database ties to one site.
	conf.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE zonectl_runtime")
		return err
	}
	if !strings.Contains(connection, "pool_max_conns") {
		allowed, err := databaseLimit(ctx, conf)
		if err != nil {
			return nil, databaseProblem(err)
		}
		conf.MaxConns = int32(max(4, min(want, allowed)))
		if allowed < want {
			slog.Warn("the database allows fewer connections than these sites can use, so a stalled site can delay others", "wanted", want, "using", conf.MaxConns)
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, conf)
	if err != nil {
		return nil, errors.New("invalid database config")
	}
	return pool, nil
}

func serve(paths []string) error {
	jsonLog()
	servers, err := loadServers(paths, false)
	if err != nil {
		return err
	}
	estate, err := newEstate(servers)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	// Keep connections beyond every site's limit for readiness checks and
	// cross-site reads.
	hooks := 0
	for _, s := range servers {
		hooks += (len(s.Webhooks) + btoi(s.Tickets != nil)) * (1 + btoi(s.Networks != ""))
	}
	pool, err := openPool(ctx, siteSlots*len(servers)+overviewReads+hooks+1)
	if err != nil {
		return err
	}
	defer pool.Close()
	for i, s := range servers {
		s.DB = store.DB{Scope: s.Provider.Scope, Pool: pool, Remote: s.Remote}
		if err = s.DB.Do(ctx, false, func(*store.Tx) error { return nil }); err == nil && i == 0 {
			err = s.DB.Registered(ctx)
		}
		if err != nil {
			return databaseProblem(err)
		}
		// One subnet has one writer. A worker and direct management of the same
		// site would undo each other.
		held := false
		err = s.DB.Do(ctx, false, func(t *store.Tx) (e error) { held, e = t.Worker(); return e })
		s.DB.Leases = err == nil
		switch {
		case s.Remote && err != nil:
			return errors.New("a remote site needs the tables from zonectl update-sql")
		case !s.Remote && err == nil && held:
			return errors.New("a worker holds site " + s.Provider.Scope.Site + ". Set Remote for it, or stop the worker")
		}
	}
	warnOutdated(ctx, servers[0].DB)
	estate.ready = func(ctx context.Context) error {
		return servers[0].DB.Do(ctx, false, func(*store.Tx) error { return nil })
	}
	for _, site := range estate.sites {
		for _, h := range site.Webhooks {
			site.deliver(ctx, h)
		}
		if site.Tickets != nil {
			site.tickets(ctx)
		}
		if site.Remote {
			continue // The worker runs schedules and domain checks.
		}
		go site.domainWatch(ctx, site.slots, domainTick)
		go site.keyWatch(ctx, site.slots, keyTick)
		if site.Watch != nil {
			go site.watch(ctx, site.slots, watchTick)
		}
		if site.Execution.Exclusive {
			if err := site.remember(ctx); err != nil {
				slog.Warn("the last change cannot be noted on this machine", "site", site.Provider.Scope.Site, "problem", err.Error())
			}
			go site.scheduler(ctx, site.slots, scheduleEvery)
			go site.recordWatch(ctx, site.slots, recordTick)
		}
	}
	slog.Info("serving", "sites", len(servers), "address", endpoint)
	api := &http.Server{Addr: endpoint, Handler: estate, ReadTimeout: 10 * time.Second, WriteTimeout: 70 * time.Second, IdleTimeout: time.Minute}
	asked, done := signal.NotifyContext(ctx, syscall.SIGTERM, os.Interrupt)
	defer done()
	err = estate.untilAsked(asked, api, api.ListenAndServe)
	stop() // before the pool closes, which waits for its connections
	return err
}

// stopTime is what running work gets when the program is asked to stop. A change
// that does not finish in it continues after the next start.
const stopTime = 25 * time.Second

// untilAsked serves until the context ends. Then it takes no new work and lets
// running requests and scheduled changes finish.
func (e *Estate) untilAsked(ctx context.Context, api *http.Server, listen func() error) error {
	failed := make(chan error, 1)
	go func() { failed <- listen() }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	slog.Info("stopping")
	last, cancel := context.WithTimeout(context.Background(), stopTime)
	defer cancel()
	err := api.Shutdown(last)
	// All work of a site holds one of its slots, also what no request asked for.
	for _, s := range e.sites {
		for range cap(s.slots) {
			select {
			case s.slots <- struct{}{}:
			case <-last.Done():
				err = last.Err()
			}
		}
	}
	if err != nil {
		slog.Warn("stopped before all work was finished. It continues after the next start")
	}
	return nil
}

// jsonLog is the log of a program that keeps running.
func jsonLog() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	running = true
}

// running tells that errors belong into that log.
var running bool
