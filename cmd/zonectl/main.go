// SPDX-License-Identifier: BUSL-1.1

// Command zonectl provides a loopback-only operator API and its CLI.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/secret"
	"zonectl/internal/store"
	"zonectl/web"
)

const endpoint = "127.0.0.1:8771"

type User struct{ ID, Role, Digest string }

// readsKey finds, in the context of a request, the function that tells which
// other sites the same person may read.
type readsKey struct{}
type Server struct {
	Validation  *provider.ValidationProfile
	IPv6        *provider.Profile6
	HoldSeconds int64
	Execution   provider.Grant
	Provider    provider.Config
	Delegated   ddi.Range
	Users       []User
	Webhooks    []Webhook              `json:",omitempty"`
	Tickets     *provider.Tickets      `json:",omitempty"`
	Challenges  []ddi.ChallengeGrant   `json:",omitempty"`
	Domains     []provider.DomainWatch `json:",omitempty"`
	Watch       *Watch                 `json:",omitempty"`
	Login       *Login                 `json:",omitempty"`
	// Emergency names users whose tokens are for use when the login is down.
	Emergency []string `json:",omitempty"`
	// Remote sites have a worker beside their DNS and DHCP servers.
	Remote bool `json:",omitempty"`
	// Networks names the tenant's network plan. The users of this site look after it.
	Networks string `json:",omitempty"`
	// Move names the provider that will serve this site's zones next.
	Move      *provider.Move `json:",omitempty"`
	Templates []ddi.Template `json:",omitempty"`
	DB        store.DB       `json:"-"`
	cache     *siteCache
	watched   *atomic.Int64 // Unix time of the last watch by this process
	logins    *logins
	estate    *Estate
}
type Report struct {
	Snapshot ddi.Snapshot
	Findings []ddi.Finding
	Repairs  []ddi.Repair
	Checked  time.Time
}

// identifier names what a request must supply for the device.
func identifier(s ddi.Scope) string {
	if s.V6() {
		return "DUID"
	}
	return "MAC address"
}

func report(s ddi.Snapshot) Report {
	now := time.Now().UTC()
	return Report{Snapshot: s, Findings: s.Findings(now), Repairs: s.Repairs(now), Checked: now}
}
func send(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func (s *Server) user(r *http.Request) (User, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(tok) < 32 {
		return User{}, false
	}
	h := sha256.Sum256([]byte(tok))
	for _, u := range s.Users {
		if subtle.ConstantTimeCompare([]byte(u.Digest), []byte(hex.EncodeToString(h[:]))) == 1 {
			return u, true
		}
	}
	if s.Login != nil && s.logins != nil {
		if p, ok := s.logins.session(tok); ok && p.login == s.Login.Name {
			if role, ok := s.Login.role(p.groups); ok {
				return User{ID: p.id, Role: role}, true
			}
		}
	}
	return User{}, false
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != endpoint {
		http.Error(w, "use the loopback address", 400)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		web.Serve(w, r)
		return
	}
	// Only the local process supervisor needs this one-bit status. Never
	// include a scope, a connection failure, or an inventory payload.
	if r.Method+" "+r.URL.Path == "GET /v1/ready" {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if s.DB.Pool == nil || s.DB.Do(ctx, false, func(*store.Tx) error { return nil }) != nil {
			send(w, 503, "unavailable")
		} else {
			send(w, 200, "ready")
		}
		return
	}
	u, ok := s.user(r)
	if !ok {
		send(w, 401, "Sign in with a valid token.")
		return
	}
	reads := func(x *estateSite) bool { _, ok := x.user(r); return ok }
	s.dispatch(w, r.WithContext(context.WithValue(r.Context(), readsKey{}, reads)), u)
}

// dispatch checks the role and runs one operation. A site worker enters here
// with the user that management authenticated.
func (s *Server) dispatch(w http.ResponseWriter, r *http.Request, u User) {
	if u.Role == monitorRole {
		send(w, 403, "This token can only read metrics.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if u.Role == validatorRole {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/challenges", "POST /v1/challenge", "POST /v1/unchallenge":
		default:
			send(w, 403, "This token can only publish and remove validation values.")
			return
		}
	}
	if u.Role == probeRole && r.Method+" "+r.URL.Path != "POST /v1/sighting" {
		send(w, 403, "This token can only report from another place.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if route := r.Method + " " + r.URL.Path; route == "GET /v1/export" || route == "GET /v1/history" {
		done, ok := load(r, u.ID)
		if !ok {
			send(w, 503, loadingText)
			return
		}
		defer done()
	}
	if s.Remote && r.Method+" "+r.URL.Path == "GET /v1/export" {
		s.forwardExport(ctx, w, r, u)
		return
	}
	if s.Remote && slices.Contains(needsSite, r.Method+" "+r.URL.Path) {
		s.forward(ctx, w, r, u)
		return
	}
	if r.Method == http.MethodPost && slices.Contains(needsSite, "POST "+r.URL.Path) {
		if err := s.DB.Alone(ctx); err != nil {
			problem := "Unable to complete this operation. Check the database and scope."
			if errors.Is(err, store.ErrFenced) {
				problem = "A worker holds this site, so this program must not change it. Set Remote for this site and restart."
			}
			send(w, 503, problem)
			return
		}
	}
	var result any
	var err error
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/retire", "POST /v1/review", "POST /v1/withdraw", "POST /v1/release":
		s.retire(ctx, w, r, u)
		return
	case "GET /v1/plan", "POST /v1/plan":
		s.externalPlan(ctx, w, r, u)
		return
	case "GET /v1/windows", "POST /v1/freeze", "POST /v1/unfreeze", "POST /v1/schedule", "POST /v1/unschedule":
		s.windows(ctx, w, r, u)
		return
	case "GET /v1/challenges", "POST /v1/challenge", "POST /v1/unchallenge":
		s.challenge(ctx, w, r, u)
		return
	case "GET /v1/domains", "POST /v1/register", "POST /v1/delegation":
		s.domains(ctx, w, r, u)
		return
	case "POST /v1/bulk":
		s.bulk(ctx, w, r, u)
		return
	case "POST /v1/sighting":
		s.sighting(ctx, w, r, u)
		return
	case "GET /v1/records", "GET /v1/recordchanges", "POST /v1/records":
		s.records(ctx, w, r, u)
		return
	case "GET /v1/tickets":
		if s.Tickets == nil {
			send(w, 404, "No ticket system is connected.")
			return
		}
		list := []store.TicketRow{}
		for _, h := range s.histories() {
			if err == nil {
				err = h.DB.Do(ctx, false, func(t *store.Tx) error {
					rows, e := t.Tickets(s.Tickets.Name, 1000)
					list = append(list, rows...)
					return e
				})
			}
		}
		result = list
	case "POST /v1/forget":
		s.forget(ctx, w, r, u)
		return
	case "GET /v1/explain":
		s.explain(ctx, w, r)
		return
	case "GET /v1/signing", "POST /v1/signing":
		s.signing(ctx, w, r, u)
		return
	case "GET /v1/networks", "GET /v1/networksheet", "POST /v1/networks":
		s.networks(ctx, w, r, u)
		return
	case "POST /v1/renumber":
		s.renumber(ctx, w, r, u)
		return
	case "GET /v1/move", "POST /v1/move":
		s.move(ctx, w, r, u)
		return
	case "POST /v1/cancel":
		s.cancel(ctx, w, r, u)
		return
	case "GET /v1/restore", "POST /v1/restore":
		s.restore(ctx, w, r, u)
		return
	case "POST /v1/capacity":
		s.capacity(ctx, w, r, u)
		return
	case "POST /v1/observe":
		s.observe(ctx, w, r, u)
		return
	case "POST /v1/apply":
		s.apply(ctx, w, r, u)
		return
	case "POST /v1/request", "POST /v1/approve":
		s.change(ctx, w, r, u)
		return
	case "GET /v1/views":
		if len(s.Provider.Views) == 0 {
			send(w, 404, "No view checks configured.")
			return
		}
		result = s.Provider.CheckViews(ctx)
	case "GET /v1/validation":
		if s.Validation == nil {
			send(w, 404, "No validation probe authorized.")
			return
		}
		result = s.Provider.CheckValidation(ctx, *s.Validation)
	case "GET /v1/dhcp6":
		if s.IPv6 == nil {
			send(w, 404, "No IPv6 scope authorized.")
			return
		}
		if r.URL.RawQuery == "" {
			result = s.Provider.Collect6(ctx, *s.IPv6)
			break
		}
		values, e := url.ParseQuery(r.URL.RawQuery)
		prefix, parseErr := ddi.V6Query(values.Get("q"))
		if e != nil || len(values) != 1 || len(values["q"]) != 1 || parseErr != nil {
			send(w, 400, "Use one IPv6 address or canonical network prefix.")
			return
		}
		result = s.Provider.Collect6(ctx, *s.IPv6).Filter(prefix)
	case "GET /v1/identity":
		result = map[string]any{"ID": u.ID, "Role": u.Role, "PlanSource": s.Provider.PlanSystem(), "Views": len(s.Provider.Views) > 0, "Move": s.Move != nil, "Networks": s.Networks != "", "Signing": len(s.Domains) > 0, "Tickets": s.Tickets != nil, "Policy": s.Provider.Policy, "Zones": s.Provider.MoreNames(), "Access": s.Provider.Access != nil, "Forwarding": s.Provider.WritesRecord(ddi.ForwardType), "DHCP": s.Provider.WritesRecord(ddi.DHCPType), "Identifier": identifier(s.Provider.Scope), "Templates": append([]ddi.Template{}, s.Templates...), "IPv6": s.IPv6 != nil, "Validation": s.Validation != nil}
	case "GET /v1/changes":
		err = s.DB.Do(ctx, false, func(t *store.Tx) error { var e error; result, e = s.allChanges(t); return e })
	case "GET /v1/device":
		id := r.URL.Query().Get("id")
		if !validID.MatchString(id) {
			send(w, 400, "Supply the device change ID.")
			return
		}
		result, err = s.device(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			send(w, 404, "No matching change in this scope.")
			return
		}
	case "GET /v1/evidence":
		id := r.URL.Query().Get("id")
		if !validID.MatchString(id) {
			send(w, 400, "Supply the device change ID.")
			return
		}
		result, err = s.evidence(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			send(w, 404, "No matching change in this scope.")
			return
		}
	case "GET /v1/export":
		if u.Role != "operator" {
			send(w, 403, "Network operator required.")
			return
		}
		bundle, e := s.export(ctx, u)
		if e != nil {
			send(w, 409, "Export requires a recorded plan and current provider data.")
			return
		}
		if r.URL.Query().Get("history") == "no" {
			result = bundle
			break
		}
		var parts map[string]json.RawMessage
		if parts, err = bundle.parts(); err == nil {
			s.sendExport(w, r, parts)
			return
		}
	case "GET /v1/history":
		s.sendHistory(w, r)
		return
	case "GET /v1/search":
		values, e := url.ParseQuery(r.URL.RawQuery)
		q := strings.TrimSpace(values.Get("q"))
		if e != nil || len(values) != 1 || len(values["q"]) != 1 || !validSearch(q) {
			send(w, 400, "Supply one inventory search term of 1 to 256 bytes.")
			return
		}
		result, err = s.search(ctx, q)
	case "GET /v1/inventory":
		snap := ddi.Snapshot{Scope: s.Provider.Scope}
		err = s.DB.Do(ctx, false, func(t *store.Tx) error {
			last, e := s.lastSaved(t)
			if last != nil {
				snap = *last.snap
			}
			return e
		})
		if err == nil {
			result = report(snap)
		}
	case "POST /v1/preview", "POST /v1/refresh":
		if u.Role != "operator" {
			send(w, 403, "Requires a network operator.")
			return
		}
		if r.URL.Path == "/v1/refresh" && s.Provider.PlanSystem() != "" {
			send(w, 409, s.Provider.PlanSystem()+" owns this site's address plan. Read and save it from there.")
			return
		}
		plan, e := s.Provider.Scope.CSV(r.Body)
		if e != nil {
			send(w, 400, e.Error())
			return
		}
		if r.URL.Path == "/v1/preview" {
			result = report(s.Provider.Collect(ctx, plan))
		} else {
			err = s.DB.Do(ctx, true, func(t *store.Tx) error {
				snap := s.Provider.Collect(ctx, plan)
				result = report(snap)
				return t.Append(u.ID, "refresh", rand.Text(), snap)
			})
		}
	default:
		send(w, 404, "Unknown action.")
		return
	}
	if err != nil {
		send(w, 503, "Unable to complete this operation. Check the database and scope.")
		return
	}
	send(w, 200, result)
}

// The first line carries a private token. Keep the buffered reader for
// the request body so data read ahead from the pipe is never discarded.
func readToken(input *bufio.Reader) (string, error) {
	line, err := input.ReadSlice('\n')
	token := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
	invalid := errors.New("expected a single newline-terminated token on standard input")
	if err != nil || len(token) < 32 || len(token) > 1024 {
		return "", invalid
	}
	for _, c := range token {
		if c < 33 || c > 126 {
			return "", invalid
		}
	}
	return token, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("use zonectl help for available commands")
	}
	switch args[0] {
	case "init", "stack", "schema", "upgrade-sql", "index-sql", "update-sql", "worker-sql", "windows-script", "help", "--help", "-h":
		return setup(args)
	}
	if args[0] == "login" {
		if len(args) != 3 {
			return errors.New("use zonectl login NAME TOKEN_FILE")
		}
		return signIn(args[1], args[2], os.Stdin, os.Stderr)
	}
	if args[0] == "unpack" {
		if len(args) != 3 {
			return errors.New("use zonectl unpack EXPORT.json DIRECTORY")
		}
		return unpackTo(args[1], args[2], os.Stdout)
	}
	if args[0] == "check" {
		if len(args) < 2 {
			return errors.New("provide one server configuration for each site, or a folder of them")
		}
		return check(args[1:], os.Stdout)
	}
	if args[0] == "worker" {
		if len(args) < 2 {
			return errors.New("provide one server configuration for each site, or a folder of them")
		}
		return runWorker(args[1:])
	}
	if args[0] == "serve" {
		if len(args) < 2 {
			return errors.New("provide one server configuration for each site, or a folder of them")
		}
		return serve(args[1:])
	}
	if args[0] == "alive" {
		if len(args) != 1 {
			return errors.New("unexpected command arguments")
		}
		return alive(http.DefaultTransport)
	}
	stream := args[0] == "--token-stdin"
	if stream {
		args = args[1:]
		if len(args) == 0 || args[0] == "ready" {
			return errors.New("use --token-stdin with an authenticated operator command")
		}
	}
	input := bufio.NewReader(os.Stdin)
	method := "GET"
	sheet := false
	var body io.Reader
	switch args[0] {
	case "dhcp6":
		if len(args) == 2 {
			if _, err := ddi.V6Query(args[1]); err != nil {
				return err
			}
			args[0] += "?q=" + url.QueryEscape(args[1])
		} else if len(args) != 1 {
			return errors.New("use dhcp6 with an optional IPv6 address or prefix")
		}
	case "search", "find":
		if len(args) != 2 || !validSearch(strings.TrimSpace(args[1])) {
			return errors.New("provide one search term")
		}
		args[0] += "?q=" + url.QueryEscape(args[1])
	case "evidence", "device":
		if len(args) != 2 || !validID.MatchString(args[1]) {
			return errors.New("provide a change ID")
		}
		args[0] += "?id=" + args[1]
	case "plan", "move", "restore":
		if len(args) == 2 {
			if args[1] == "-" {
				body = input
			} else {
				file, err := os.Open(args[1])
				if err != nil {
					return err
				}
				defer file.Close()
				body = file
			}
			method = "POST"
		} else if len(args) != 1 {
			return errors.New("use " + args[0] + " to read, or add a file to act")
		}
	case "ready", "sites", "overview", "metrics", "windows", "signing", "tickets", "domains", "challenges", "history", "views", "validation", "inventory", "changes", "export", "identity":
		if len(args) != 1 {
			return errors.New("unexpected command arguments")
		}
	case "networks", "records":
		if len(args) > 2 || len(args) == 2 && !validSearch(strings.TrimSpace(args[1])) {
			return errors.New("use " + args[0] + " with one optional search term")
		}
		if len(args) == 2 {
			args[0] += "?q=" + url.QueryEscape(args[1])
		}
	case "explain":
		if len(args) < 2 || len(args) > 4 {
			return errors.New("use zonectl explain NAME [TYPE] [CLIENT_ADDRESS]")
		}
		q := url.Values{"name": {args[1]}}
		for _, x := range args[2:] {
			if _, err := netip.ParseAddr(x); err == nil {
				q.Set("from", x)
			} else {
				q.Set("type", x)
			}
		}
		args[0] += "?" + q.Encode()
	case "record":
		if len(args) == 2 && args[1] == "list" {
			args = []string{"recordchanges"}
			break
		}
		raw, err := recordCall(args, input)
		if err != nil {
			return err
		}
		method, body, args = "POST", bytes.NewReader(raw), []string{"records"}
	case "key":
		raw, err := keyCall(args)
		if err != nil {
			return err
		}
		method, body, args = "POST", bytes.NewReader(raw), []string{"signing"}
	case "network", "renumber":
		if sheet = len(args) == 2 && args[0] == "network" && args[1] == "sheet"; sheet {
			args = []string{"networksheet"}
			break
		}
		raw, err := networkCall(args, input)
		if err != nil {
			return err
		}
		method, body = "POST", bytes.NewReader(raw)
		if args[0] == "network" {
			args = []string{"networks"}
		}
	case "forget":
		if len(args) != 2 {
			return errors.New("use zonectl forget NAME")
		}
		raw, err := json.Marshal(map[string]string{"Name": args[1]})
		if err != nil {
			return err
		}
		method, body = "POST", bytes.NewReader(raw)
	case "delegation", "logout":
		if len(args) != 1 {
			return errors.New("unexpected command arguments")
		}
		method, body = "POST", strings.NewReader(`{"Check":"now"}`)
	case "register", "sighting", "bulk", "challenge", "unchallenge", "cancel", "freeze", "unfreeze", "schedule", "unschedule", "capacity", "preview", "refresh", "request", "approve", "apply", "observe", "retire", "review", "withdraw", "release":
		if len(args) != 2 {
			return errors.New("provide an input file path")
		}
		if args[1] == "-" {
			body = input
		} else {
			file, err := os.Open(args[1])
			if err != nil {
				return err
			}
			defer file.Close()
			body = file
		}
		method = "POST"
	default:
		return errors.New("unknown command")
	}
	req, err := http.NewRequest(method, "http://"+endpoint+"/v1/"+args[0], body)
	if err != nil {
		return err
	}
	if stream {
		token, err := readToken(input)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	} else if args[0] != "ready" {
		tok, err := secret.Read(os.Getenv("ZONECTL_TOKEN_FILE"))
		if exposed := (secret.Exposed{}); errors.As(err, &exposed) {
			return err
		}
		if err != nil {
			return errors.New("set ZONECTL_TOKEN_FILE to a private token file")
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	}
	if site := os.Getenv("ZONECTL_SITE"); site != "" {
		req.Header.Set("Zonectl-Site", site)
	}
	if args[0] == "preview" || args[0] == "refresh" || args[0] == "register" {
		req.Header.Set("Content-Type", "text/csv")
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	wait := 55 * time.Second
	if args[0] == "export" || args[0] == "history" {
		wait = longTime + time.Minute
	}
	client := http.Client{Timeout: wait, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if sheet && resp.StatusCode == 200 {
		var out struct{ Sheet string }
		if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return errors.New("unexpected answer")
		}
		_, err = io.WriteString(os.Stdout, out.Sheet)
		return err
	}
	if resp.StatusCode == 200 {
		n, err := io.Copy(os.Stdout, resp.Body)
		switch {
		case err != nil:
			return fmt.Errorf("the answer broke off, so what you have is not complete: %w", err)
		case n == 0:
			return errors.New("the answer is empty")
		}
		return nil
	}
	text, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err == nil {
		_, err = os.Stdout.Write(text)
	}
	if err != nil {
		return err
	}
	// Someone who sends the output to a file or a pipe sees the reason as well.
	var why string
	if out, e := os.Stdout.Stat(); e == nil && out.Mode()&os.ModeCharDevice == 0 && json.Unmarshal(text, &why) == nil {
		return fmt.Errorf("request failed (%d): %s", resp.StatusCode, why)
	}
	return fmt.Errorf("request failed (%d)", resp.StatusCode)
}

// alive succeeds if the program answers at all. A supervisor can restart one
// that does not, and leaves it alone while only the database is away.
func alive(way http.RoundTripper) error {
	client := http.Client{Timeout: 5 * time.Second, Transport: way}
	resp, err := client.Get("http://" + endpoint + "/v1/ready")
	if err != nil {
		return errors.New("zonectl does not answer on " + endpoint)
	}
	resp.Body.Close()
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if running {
			slog.Error(err.Error())
			os.Exit(1)
		}
		log.Fatal(err)
	}
}
