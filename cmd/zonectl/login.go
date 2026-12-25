// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"zonectl/internal/provider"
	"zonectl/internal/secret"
	"zonectl/internal/store"
)

// Login lets people of an organization sign in through its OpenID Connect
// provider. Roles maps their groups to one role at this site.
type Login struct {
	Name, Issuer, ClientID string
	ClientSecretFile       string            `json:",omitempty"`
	CAFile                 string            `json:",omitempty"`
	Hosts                  []string          `json:",omitempty"` // further hosts of the provider
	Scopes                 []string          `json:",omitempty"`
	GroupsClaim            string            `json:",omitempty"`
	Hours                  int               `json:",omitempty"`
	Roles                  map[string]string // group to role
}

const (
	loginWait   = 10 * time.Minute // from the start to the return from the provider
	handoffWait = 2 * time.Minute  // from the return to the first use
	openSignIns = 1000             // that one login keeps. The oldest gives way to a new one
	maxSessions = 20               // of one person. The oldest ends when another begins
	// A person must have signed in as an operator this recently for a change
	// they scheduled to start.
	scheduleTrust = 30 * 24 * time.Hour
)

var (
	loginName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
	challengeOK = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	unsafeName  = regexp.MustCompile(`[^A-Za-z0-9._@+-]`)
	loginAlgs   = []string{oidc.RS256, oidc.PS256, oidc.ES256, oidc.ES384, oidc.EdDSA}
)

func (l Login) validate() error {
	if !loginName.MatchString(l.Name) || !provider.RestrictedURL(l.Issuer) || l.ClientID == "" || len(l.Roles) == 0 || l.Hours < 0 || l.Hours > 12 {
		return errors.New("a login needs a short name, an https issuer, a client ID, up to 12 hours and at least one group")
	}
	for _, f := range []string{l.ClientSecretFile, l.CAFile} {
		if f != "" && !strings.HasPrefix(f, "/") {
			return errors.New("login files need absolute paths")
		}
	}
	for group, role := range l.Roles {
		if group == "" || !slices.Contains([]string{"operator", "approver", "observer", "requester"}, role) {
			return errors.New("a login group maps to operator, approver, observer or requester")
		}
	}
	for _, h := range l.Hosts {
		if u, err := url.Parse("https://" + h); err != nil || u.Host != h || h == "" {
			return errors.New("login hosts are plain host names")
		}
	}
	return nil
}

// role returns the only role these groups give here. Two roles would let one
// person skip the separation between them, so they give none.
func (l Login) role(groups []string) (string, bool) {
	found := ""
	for _, g := range groups {
		if r := l.Roles[g]; r != "" && r != found {
			if found != "" {
				return "", false
			}
			found = r
		}
	}
	return found, found != ""
}

// person is someone the provider vouched for. The part after # never changes,
// even if the provider lets people rename themselves.
type person struct {
	id, login string
	groups    []string
	until     time.Time
}

// same tells whether two user IDs are one person.
func same(a, b string) bool {
	_, x, ok := strings.Cut(a, "#")
	_, y, also := strings.Cut(b, "#")
	if ok && also {
		return x == y
	}
	return a == b
}

type pendingLogin struct {
	login, challenge, nonce, verifier string
	until                             time.Time
}
type handoff struct {
	person    person
	challenge string
	until     time.Time
}

// logins keeps open sign-ins and sessions in memory only. A restart signs
// everyone out.
type logins struct {
	mu        sync.Mutex
	config    map[string]Login
	providers map[string]*oidc.Provider
	pending   map[string]pendingLogin
	handoffs  map[string]handoff
	sessions  map[[32]byte]person
	emergency map[string]time.Time
	now       func() time.Time
}

func newLogins() *logins {
	return &logins{config: map[string]Login{}, providers: map[string]*oidc.Provider{}, pending: map[string]pendingLogin{}, handoffs: map[string]handoff{},
		sessions: map[[32]byte]person{}, emergency: map[string]time.Time{}, now: time.Now}
}

// add accepts the same login at several sites if only the roles differ.
func (l *logins) add(c Login) error {
	c.Roles = nil
	if old, ok := l.config[c.Name]; ok && !reflect.DeepEqual(old, c) {
		return errors.New("sites describe the login " + c.Name + " differently")
	}
	l.config[c.Name] = c
	return nil
}

// makeRoom drops the oldest of these entries until one more fits. A flood of
// sign-ins can so never keep anyone out for long, and never touches the entries
// of another login or person. The caller holds the lock.
func makeRoom[K comparable, V any](m map[K]V, limit int, these func(V) bool, until func(V) time.Time) {
	var keys []K
	for k, v := range m {
		if these(v) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b K) int { return until(m[a]).Compare(until(m[b])) })
	for _, k := range keys[:max(0, len(keys)-limit+1)] {
		delete(m, k)
	}
}

// sweep drops everything that expired. The caller holds the lock.
func (l *logins) sweep() {
	now := l.now()
	for k, v := range l.pending {
		if now.After(v.until) {
			delete(l.pending, k)
		}
	}
	for k, v := range l.handoffs {
		if now.After(v.until) {
			delete(l.handoffs, k)
		}
	}
	for k, v := range l.sessions {
		if now.After(v.until) {
			delete(l.sessions, k)
		}
	}
}

func (l *logins) session(token string) (person, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.sessions[sha256.Sum256([]byte(token))]
	return p, ok && l.now().Before(p.until)
}

// knownHosts refuses every connection that is not to the configured provider,
// even if its own discovery document names another host.
type knownHosts struct {
	next  http.RoundTripper
	hosts []string
}

func (k knownHosts) RoundTrip(r *http.Request) (*http.Response, error) {
	if !slices.Contains(k.hosts, r.URL.Host) {
		return nil, errors.New("the provider refers to a host that is not configured")
	}
	return k.next.RoundTrip(r)
}

func (c Login) hosts() []string {
	u, _ := url.Parse(c.Issuer)
	return append([]string{u.Host}, c.Hosts...)
}

func (c Login) client() (*http.Client, error) {
	client, err := provider.RestrictedClient(c.CAFile)
	if err != nil {
		return nil, err
	}
	client.Timeout = 10 * time.Second
	client.Transport = knownHosts{client.Transport, c.hosts()}
	return client, nil
}

// connect reads the provider's discovery document once and keeps it.
func (l *logins) connect(c Login) (*oidc.Provider, *oauth2.Config, *http.Client, error) {
	client, err := c.client()
	if err != nil {
		return nil, nil, nil, err
	}
	l.mu.Lock()
	p := l.providers[c.Name]
	l.mu.Unlock()
	if p == nil {
		// The provider keeps this context for reading keys later.
		if p, err = oidc.NewProvider(oidc.ClientContext(context.Background(), client), c.Issuer); err != nil {
			return nil, nil, nil, err
		}
		if u, e := url.Parse(p.Endpoint().AuthURL); e != nil || !slices.Contains(c.hosts(), u.Host) || u.Scheme != "https" && !strings.HasPrefix(c.Issuer, "http://") {
			return nil, nil, nil, errors.New("the provider refers to a host that is not configured")
		}
		l.mu.Lock()
		l.providers[c.Name] = p
		l.mu.Unlock()
	}
	conf := &oauth2.Config{ClientID: c.ClientID, Endpoint: p.Endpoint(), RedirectURL: "http://" + endpoint + "/callback", Scopes: append([]string{oidc.ScopeOpenID, "profile", "email"}, c.Scopes...)}
	conf.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	if c.ClientSecretFile != "" {
		raw, err := secret.Read(c.ClientSecretFile)
		if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
			return nil, nil, nil, secret.Reason(err, "missing login client secret")
		}
		conf.ClientSecret = strings.TrimSpace(string(raw))
		conf.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	return p, conf, client, nil
}

// start sends the browser to the provider. The challenge belongs to a secret
// that only the starting page or terminal knows.
func (l *logins) start(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	l.mu.Lock()
	c, ok := l.config[q.Get("name")]
	l.mu.Unlock()
	// Browsers tell where a request comes from. No other website may start this.
	from := r.Header.Get("Sec-Fetch-Site")
	if r.Method != http.MethodGet || !challengeOK.MatchString(q.Get("challenge")) || from != "" && from != "none" && from != "same-origin" {
		http.Error(w, "Start the sign-in from zonectl.", 400)
		return
	}
	if !ok {
		http.Redirect(w, r, "/#login-unknown", http.StatusFound)
		return
	}
	_, conf, _, err := l.connect(c)
	if err != nil {
		slog.Warn("login provider unavailable", "login", c.Name, "problem", err.Error())
		http.Redirect(w, r, "/#login-unavailable", http.StatusFound)
		return
	}
	x := pendingLogin{c.Name, q.Get("challenge"), rand.Text(), oauth2.GenerateVerifier(), l.now().Add(loginWait)}
	state := rand.Text()
	l.mu.Lock()
	l.sweep()
	makeRoom(l.pending, openSignIns, func(p pendingLogin) bool { return p.login == x.login }, func(p pendingLogin) time.Time { return p.until })
	l.pending[state] = x
	l.mu.Unlock()
	http.Redirect(w, r, conf.AuthCodeURL(state, oidc.Nonce(x.nonce), oauth2.S256ChallengeOption(x.verifier)), http.StatusFound)
}

// callback receives the browser back. It hands the browser a code that is
// useless without the secret of the page or terminal that started the sign-in.
func (l *logins) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	l.mu.Lock()
	l.sweep()
	x, ok := l.pending[q.Get("state")]
	delete(l.pending, q.Get("state"))
	c := l.config[x.login]
	l.mu.Unlock()
	fail := func(problem string) {
		slog.Warn("sign-in failed", "login", c.Name, "problem", problem)
		http.Redirect(w, r, "/#login-failed", http.StatusFound)
	}
	if !ok || r.Method != http.MethodGet {
		fail("unknown or expired sign-in")
		return
	}
	if iss := q.Get("iss"); iss != "" && iss != c.Issuer {
		fail("answer from another issuer")
		return
	}
	if q.Get("code") == "" {
		fail("the provider refused it")
		return
	}
	p, err := l.identify(r.Context(), c, x, q.Get("code"))
	if err != nil {
		fail(err.Error())
		return
	}
	id := rand.Text()
	l.mu.Lock()
	l.handoffs[id] = handoff{p, x.challenge, l.now().Add(handoffWait)}
	l.mu.Unlock()
	http.Redirect(w, r, "/#login="+id, http.StatusFound)
}

func (l *logins) identify(ctx context.Context, c Login, x pendingLogin, code string) (person, error) {
	provider, conf, client, err := l.connect(c)
	if err != nil {
		return person{}, err
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, client), 15*time.Second)
	defer cancel()
	token, err := conf.Exchange(ctx, code, oauth2.VerifierOption(x.verifier))
	if err != nil {
		// The error can hold the provider's whole reply.
		return person{}, errors.New("the provider did not accept the code")
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := provider.Verifier(&oidc.Config{ClientID: c.ClientID, SupportedSigningAlgs: loginAlgs}).Verify(ctx, raw)
	if err != nil {
		return person{}, errors.New("the identity token is not valid")
	}
	if id.Subject == "" || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(x.nonce)) != 1 {
		return person{}, errors.New("the identity token belongs to another sign-in")
	}
	claims := map[string]any{}
	if err = id.Claims(&claims); err != nil {
		return person{}, errors.New("the identity token cannot be read")
	}
	if party, _ := claims["azp"].(string); len(id.Audience) > 1 && party != c.ClientID {
		return person{}, errors.New("the identity token was issued to another client")
	}
	name := "user"
	for _, k := range []string{"email", "preferred_username"} {
		if v, _ := claims[k].(string); v != "" {
			name = v
		}
	}
	name = unsafeName.ReplaceAllString(name, "_")
	fixed := sha256.Sum256([]byte(c.Issuer + "\x00" + id.Subject))
	out := person{id: name[:min(len(name), 64)] + "#" + hex.EncodeToString(fixed[:8]), login: c.Name}
	key := c.GroupsClaim
	if key == "" {
		key = "groups"
	}
	switch v := claims[key].(type) {
	case string:
		out.groups = []string{v}
	case []any:
		for _, g := range v {
			if text, ok := g.(string); ok {
				out.groups = append(out.groups, text)
			}
		}
	}
	hours := c.Hours
	if hours == 0 {
		hours = 8
	}
	out.until = l.now().Add(time.Duration(hours) * time.Hour)
	return out, nil
}

// claim exchanges both halves of a finished sign-in for a session. Each code
// works once, also when the secret is wrong.
func (l *logins) claim(id, verifier string) (person, bool) {
	sum := sha256.Sum256([]byte(verifier))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep()
	h, ok := l.handoffs[id]
	delete(l.handoffs, id)
	return h.person, ok && subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(h.challenge)) == 1
}

func (e *Estate) openSession(w http.ResponseWriter, r *http.Request) {
	var id, verifier string
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !readInput(r.Body, fields{"ID": &id, "Verifier": &verifier}) {
		send(w, 400, "Supply ID and Verifier.")
		return
	}
	p, ok := e.logins.claim(id, verifier)
	if !ok {
		send(w, 401, "This sign-in expired or was started elsewhere. Sign in again.")
		return
	}
	// Every site records who signed in with which role before the session works.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	count := 0
	for _, s := range e.sites {
		if s.Login == nil || s.Login.Name != p.login {
			continue
		}
		role, ok := s.Login.role(p.groups)
		if !ok {
			continue
		}
		if err := s.DB.Do(ctx, true, func(t *store.Tx) error {
			return t.Append(p.id, "sign-in", rand.Text(), map[string]string{"Login": p.login, "Role": role})
		}); err != nil {
			send(w, 503, "The sign-in could not be recorded. Check the database.")
			return
		}
		count++
	}
	if count == 0 {
		send(w, 403, "Your account has no single role here. An administrator must map exactly one of your groups to a role.")
		return
	}
	token := rand.Text() + rand.Text()
	e.logins.mu.Lock()
	makeRoom(e.logins.sessions, maxSessions, func(x person) bool { return same(x.id, p.id) }, func(x person) time.Time { return x.until })
	e.logins.sessions[sha256.Sum256([]byte(token))] = p
	e.logins.mu.Unlock()
	slog.Info("signed in", "user", p.id, "login", p.login, "sites", count)
	send(w, 200, map[string]any{"Token": token, "User": p.id, "Expires": p.until.UTC()})
}

func (e *Estate) closeSession(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	e.logins.mu.Lock()
	delete(e.logins.sessions, sha256.Sum256([]byte(token)))
	e.logins.mu.Unlock()
	send(w, 200, "Signed out.")
}

// loginNames lists what the sign-in page offers to anyone who opens it. Tenants
// must not learn about each other there. With several of them the list holds
// only an empty name, and the page asks people for the name of their sign-in.
func (e *Estate) loginNames() []string {
	tenants := map[string]bool{}
	for _, s := range e.sites {
		if s.Login != nil {
			tenants[s.Provider.Scope.Tenant] = true
		}
	}
	if len(tenants) > 1 {
		return []string{""}
	}
	out := []string{}
	for name := range e.logins.config {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// breakGlass records each use of an emergency token, at most once an hour. If
// that fails, the token does not work.
func (e *Estate) breakGlass(ctx context.Context, s *estateSite, u User) error {
	if !slices.Contains(s.Emergency, u.ID) {
		return nil
	}
	key := s.id + "/" + u.ID
	now := e.logins.now()
	e.logins.mu.Lock()
	recent := now.Sub(e.logins.emergency[key]) < time.Hour
	e.logins.mu.Unlock()
	if recent {
		return nil
	}
	if err := s.DB.Do(ctx, true, func(t *store.Tx) error {
		return t.Append(u.ID, "emergency-access", rand.Text(), map[string]string{"Role": u.Role})
	}); err != nil {
		return err
	}
	e.logins.mu.Lock()
	e.logins.emergency[key] = now
	e.logins.mu.Unlock()
	slog.Warn("emergency access", "site", s.Provider.Scope.Site, "user", u.ID)
	return nil
}

// mayStillOperate decides whether a change may start with the authority of the
// person who scheduled it.
func (s *Server) mayStillOperate(t *store.Tx, id string, now time.Time) (bool, error) {
	if !strings.Contains(id, "#") {
		return slices.ContainsFunc(s.Users, func(u User) bool { return u.ID == id && u.Role == "operator" }), nil
	}
	if s.Login == nil {
		return false, nil
	}
	_, fixed, _ := strings.Cut(id, "#")
	role, at, err := t.LastSignIn(fixed)
	return role == "operator" && now.Sub(at) < scheduleTrust, err
}
