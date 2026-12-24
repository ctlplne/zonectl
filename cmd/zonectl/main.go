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
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"zonectl/internal/ddi"
	"zonectl/internal/provider"
	"zonectl/internal/store"
	"zonectl/web"
)

const endpoint = "127.0.0.1:8771"

type User struct{ ID, Role, Digest string }
type Server struct {
	Validation  *provider.ValidationProfile
	IPv6        *provider.Profile6
	HoldSeconds int64
	Execution   provider.Grant
	Provider    provider.Config
	Delegated   ddi.Range
	Users       []User
	DB          store.DB `json:"-"`
}
type Report struct {
	Snapshot ddi.Snapshot
	Findings []ddi.Finding
}

func report(s ddi.Snapshot) Report { return Report{s, s.Findings(time.Now())} }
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
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var result any
	var err error
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/retire", "POST /v1/review", "POST /v1/withdraw", "POST /v1/release":
		s.retire(ctx, w, r, u)
		return
	case "GET /v1/netbox", "POST /v1/netbox":
		s.netbox(ctx, w, r, u)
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
		result = map[string]any{"ID": u.ID, "Role": u.Role, "NetBox": s.Provider.NetBox != nil, "Views": len(s.Provider.Views) > 0, "IPv6": s.IPv6 != nil, "Validation": s.Validation != nil}
	case "GET /v1/changes":
		err = s.DB.Do(ctx, false, func(t *store.Tx) error { var e error; result, e = t.List(); return e })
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
		result, err = s.export(ctx, u)
		if err != nil {
			send(w, 409, "Export requires a recorded plan and current provider data.")
			return
		}
	case "GET /v1/history":
		err = s.DB.Do(ctx, false, func(t *store.Tx) error { var e error; result, e = t.History(); return e })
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
			e := t.Latest("refresh", &snap)
			if errors.Is(e, pgx.ErrNoRows) {
				return nil
			}
			return e
		})
		result = report(snap)
	case "POST /v1/preview", "POST /v1/refresh":
		if u.Role != "operator" {
			send(w, 403, "Requires a network operator.")
			return
		}
		if r.URL.Path == "/v1/refresh" && s.Provider.NetBox != nil {
			send(w, 409, "NetBox owns this site's address plan. Save it from NetBox.")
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
	case "init", "schema", "upgrade-sql", "help", "--help", "-h":
		return setup(args)
	}
	if args[0] == "serve" && len(args) == 2 {
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		var s Server
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&s); err != nil {
			return err
		}
		if dec.Decode(&struct{}{}) != io.EOF {
			return errors.New("unexpected trailing configuration")
		}
		if err = s.Provider.Validate(); err != nil {
			return err
		}
		// Refuse a grant that cannot work before anyone relies on it.
		if s.Execution != (provider.Grant{}) {
			if err = s.Provider.Manage(s.Execution); err != nil {
				return err
			}
		}
		if len(s.Users) == 0 {
			return errors.New("no operators configured")
		}
		seen := map[string]bool{}
		for _, u := range s.Users {
			switch u.Role {
			case "operator", "approver", "observer", "requester":
			default:
				return errors.New("invalid role")
			}
			_, digestErr := hex.DecodeString(u.Digest)
			if u.ID == "" || seen["id:"+u.ID] || len(u.Digest) != 64 || digestErr != nil || u.Digest != strings.ToLower(u.Digest) || seen[u.Digest] {
				return errors.New("invalid or duplicate identity")
			}
			seen["id:"+u.ID] = true
			seen[u.Digest] = true
		}
		ctx := context.Background()
		pool, err := pgxpool.New(ctx, os.Getenv("ZONECTL_DB"))
		if err != nil {
			return errors.New("invalid database config")
		}
		defer pool.Close()
		s.DB = store.DB{Scope: s.Provider.Scope, Pool: pool}
		if err = s.DB.Do(ctx, false, func(*store.Tx) error { return nil }); err != nil {
			return errors.New("check database availability, runtime identity and isolation policies")
		}
		api := http.Server{Addr: endpoint, Handler: &s, ReadTimeout: 10 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: time.Minute}
		return api.ListenAndServe()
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
	case "search":
		if len(args) != 2 || !validSearch(strings.TrimSpace(args[1])) {
			return errors.New("provide one search term")
		}
		args[0] += "?q=" + url.QueryEscape(args[1])
	case "evidence":
		if len(args) != 2 || !validID.MatchString(args[1]) {
			return errors.New("provide a change ID")
		}
		args[0] += "?id=" + args[1]
	case "netbox":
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
			return errors.New("use netbox to read, or netbox with a revision file to save")
		}
	case "ready", "history", "views", "validation", "inventory", "changes", "export", "identity":
		if len(args) != 1 {
			return errors.New("unexpected command arguments")
		}
	case "capacity", "preview", "refresh", "request", "approve", "apply", "observe", "retire", "review", "withdraw", "release":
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
		tok, err := os.ReadFile(os.Getenv("ZONECTL_TOKEN_FILE"))
		if err != nil {
			return errors.New("set ZONECTL_TOKEN_FILE to a private token file")
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	}
	if args[0] == "preview" || args[0] == "refresh" {
		req.Header.Set("Content-Type", "text/csv")
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{Timeout: 55 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err = io.Copy(os.Stdout, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("request failed (%d)", resp.StatusCode)
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
