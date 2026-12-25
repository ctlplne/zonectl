// SPDX-License-Identifier: BUSL-1.1

//go:build db

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"zonectl/internal/store"
)

// identityProvider signs real tokens and can be told to misbehave.
type identityProvider struct {
	*httptest.Server
	key    *ecdsa.PrivateKey
	claims obj // the next person
	twist  func(claims obj, key **ecdsa.PrivateKey)
	codes  map[string][2]string // code to nonce and PKCE challenge
	keys   string               // overrides the key address
}

func newProvider(t *testing.T) *identityProvider {
	p := &identityProvider{codes: map[string][2]string{}}
	p.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		keys := p.URL + "/keys"
		if p.keys != "" {
			keys = p.keys
		}
		reply(w, obj{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token", "jwks_uri": keys, "id_token_signing_alg_values_supported": []string{"ES256", "none"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		saved, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		id, password, _ := r.BasicAuth()
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != saved[1] || id != "zonectl" || password != "synthetic-client-secret" || r.Form.Get("redirect_uri") != "http://"+endpoint+"/callback" {
			w.WriteHeader(400)
			reply(w, obj{"error": "invalid_grant"})
			return
		}
		claims := obj{"iss": p.URL, "aud": "zonectl", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": saved[0]}
		for k, v := range p.claims {
			claims[k] = v
		}
		key := p.key
		if p.twist != nil {
			p.twist(claims, &key)
		}
		body, _ := json.Marshal(claims)
		token := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(body) + "."
		if key != nil {
			signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
			signed, _ := signer.Sign(body)
			token, _ = signed.CompactSerialize()
		}
		reply(w, obj{"access_token": "unused", "token_type": "Bearer", "id_token": token})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func TestOrganizationSignIn(t *testing.T) {
	b := newBench(t)
	idp := newProvider(t)
	secretFile := filepath.Join(t.TempDir(), "client")
	os.WriteFile(secretFile, []byte("synthetic-client-secret\n"), 0600)
	b.Login = &Login{Name: "Example", Issuer: idp.URL, ClientID: "zonectl", ClientSecretFile: secretFile, Roles: map[string]string{"net-dev": "requester", "net-review": "approver", "net-ops": "operator"}}
	b.Emergency = []string{"reviewer"}
	if err := b.Login.validate(); err != nil {
		t.Fatal(err)
	}
	e, err := newEstate([]*Server{b.Server})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, "http://"+endpoint+path, bytes.NewReader(raw))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w
	}
	const verifier = "synthetic-verifier-of-this-tab"
	// begin returns the answer the provider would send the browser back with.
	begin := func() url.Values {
		t.Helper()
		w := call("GET", "/login?name=Example&challenge="+challengeOf(verifier), "", nil)
		u, _ := url.Parse(w.Header().Get("Location"))
		q := u.Query()
		if w.Code != 302 || !strings.HasPrefix(u.String(), idp.URL+"/auth?") || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || strings.Contains(u.String(), verifier) {
			t.Fatal(w.Code, u)
		}
		code := rand.Text()
		idp.codes[code] = [2]string{q.Get("nonce"), q.Get("code_challenge")}
		return url.Values{"code": {code}, "state": {q.Get("state")}}
	}
	finish := func(q url.Values) string {
		w := call("GET", "/callback?"+q.Encode(), "", nil)
		return w.Header().Get("Location")
	}
	signIn := func(sub, name string, groups ...string) (string, int) {
		t.Helper()
		idp.claims = obj{"sub": sub, "preferred_username": name, "groups": groups}
		id, ok := strings.CutPrefix(finish(begin()), "/#login=")
		if !ok {
			t.Fatal("no code")
		}
		w := call("POST", "/v1/session", "", obj{"ID": id, "Verifier": verifier})
		var s struct{ Token, User string }
		json.Unmarshal(w.Body.Bytes(), &s)
		return s.Token, w.Code
	}

	if w := call("GET", "/v1/logins", "", nil); w.Body.String() != "[\"Example\"]\n" {
		t.Fatal(w.Body)
	}
	for _, bad := range []string{"/login", "/login?name=Example&challenge=short"} {
		if w := call("GET", bad, "", nil); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	if w := call("GET", "/login?name=Other&challenge="+challengeOf("x"), "", nil); w.Code != 302 || w.Header().Get("Location") != "/#login-unknown" {
		t.Fatal(w.Code, w.Header())
	}
	// Another website, open in the same browser, starts nothing here.
	for from, want := range map[string]int{"cross-site": 400, "same-site": 400, "same-origin": 302, "none": 302} {
		r := httptest.NewRequest("GET", "http://"+endpoint+"/login?name=Example&challenge="+challengeOf("x"), nil)
		r.Header.Set("Sec-Fetch-Site", from)
		w := httptest.NewRecorder()
		if e.ServeHTTP(w, r); w.Code != want {
			t.Error(from, w.Code)
		}
	}
	dev, code := signIn("u1", "dev@example.test", "net-dev", "staff")
	if code != 200 || len(dev) < 32 {
		t.Fatal(code)
	}
	if w := call("GET", "/v1/identity", dev, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"Role":"requester"`) || !strings.Contains(w.Body.String(), "dev@example.test#") {
		t.Fatal(w.Body)
	}
	if w := call("POST", "/v1/refresh", dev, nil); w.Code != 403 {
		t.Fatal("a requester saved a plan", w.Code)
	}
	for _, groups := range [][]string{{"staff"}, {}, {"net-ops", "net-review"}} {
		if _, code := signIn("u9", "x", groups...); code != 403 {
			t.Fatal("got a session with", groups, code)
		}
	}

	// Every tampered answer ends without a code.
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	idp.claims = obj{"sub": "u1", "groups": []string{"net-ops"}}
	for name, twist := range map[string]func(obj, **ecdsa.PrivateKey){
		"unsigned token": func(_ obj, k **ecdsa.PrivateKey) { *k = nil },
		"foreign key":    func(_ obj, k **ecdsa.PrivateKey) { *k = stranger },
		"other audience": func(c obj, _ **ecdsa.PrivateKey) { c["aud"] = "someone-else" },
		"shared audience": func(c obj, _ **ecdsa.PrivateKey) {
			c["aud"], c["azp"] = []string{"zonectl", "someone-else"}, "someone-else"
		},
		"other issuer":   func(c obj, _ **ecdsa.PrivateKey) { c["iss"] = "https://id.example/" },
		"expired":        func(c obj, _ **ecdsa.PrivateKey) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"other nonce":    func(c obj, _ **ecdsa.PrivateKey) { c["nonce"] = "replayed" },
		"without person": func(c obj, _ **ecdsa.PrivateKey) { delete(c, "sub") },
	} {
		idp.twist = twist
		if to := finish(begin()); to != "/#login-failed" {
			t.Error(name, to)
		}
	}
	idp.twist = nil
	q := begin()
	if to := finish(url.Values{"state": q["state"], "error": {"access_denied"}}); to != "/#login-failed" {
		t.Fatal(to)
	}
	if to := finish(q); to != "/#login-failed" {
		t.Fatal("a state worked twice", to)
	}
	q = begin()
	q.Set("iss", "https://id.example/")
	if to := finish(q); to != "/#login-failed" {
		t.Fatal("accepted an answer from another issuer", to)
	}
	// The code from the browser is worthless without the secret of the starter.
	id := strings.TrimPrefix(finish(begin()), "/#login=")
	if w := call("POST", "/v1/session", "", obj{"ID": id, "Verifier": "guess"}); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call("POST", "/v1/session", "", obj{"ID": id, "Verifier": verifier}); w.Code != 401 {
		t.Fatal("a code survived a wrong secret", w.Code)
	}

	// Renaming an account does not make two people out of one.
	var w store.Work
	r := call("POST", "/v1/request", dev, obj{"ID": "printer-07-001", "Request": obj{"Name": "printer-07.lab.test", "Device": "02:00:00:00:00:07", "Owner": "Facilities", "Reason": "test", "RetireOn": "2099-01-01"}})
	if json.Unmarshal(r.Body.Bytes(), &w); r.Code != 200 {
		t.Fatal(r.Body)
	}
	approve := obj{"ID": "printer-07-001", "Revision": w.Revision}
	renamed, _ := signIn("u1", "someone.else@example.test", "net-review")
	if r = call("POST", "/v1/approve", renamed, approve); r.Code == 200 {
		t.Fatal("approved their own request under another name")
	}
	reviewer, _ := signIn("u2", "review@example.test", "net-review")
	if r = call("POST", "/v1/approve", reviewer, approve); r.Code != 200 {
		t.Fatal(r.Body)
	}

	// A schedule runs on the authority of a recent operator sign-in.
	may := func(user string, now time.Time) (ok bool) {
		if err := b.DB.Do(t.Context(), false, func(tx *store.Tx) (e error) { ok, e = b.mayStillOperate(tx, user, now); return e }); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	who := func(token string) string {
		var x struct{ ID string }
		json.Unmarshal(call("GET", "/v1/identity", token, nil).Body.Bytes(), &x)
		return x.ID
	}
	ops, _ := signIn("u3", "ops@example.test", "net-ops")
	name := who(ops)
	if !may(name, time.Now()) || may(name, time.Now().Add(scheduleTrust+time.Hour)) || may(who(dev), time.Now()) || may("ops@example.test#0000000000000000", time.Now()) || !may("netops", time.Now()) {
		t.Fatal("wrong authority for schedules")
	}
	signIn("u3", "ops@example.test", "net-dev")
	if may(name, time.Now()) {
		t.Fatal("a former operator still has authority")
	}

	// Another person's sessions, or a flood of sign-ins, end nobody else's.
	var mine []string
	for range maxSessions + 1 {
		s, _ := signIn("u4", "eager@example.test", "net-dev")
		mine = append(mine, s)
	}
	if call("GET", "/v1/identity", mine[0], nil).Code != 401 || call("GET", "/v1/identity", mine[1], nil).Code != 200 || call("GET", "/v1/identity", ops, nil).Code != 200 {
		t.Fatal("the limit of sessions ended the wrong one")
	}

	if r = call("POST", "/v1/logout", ops, nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r = call("GET", "/v1/identity", ops, nil); r.Code != 401 {
		t.Fatal("a session survived sign-out", r.Code)
	}
	e.logins.now = func() time.Time { return time.Now().Add(9 * time.Hour) }
	if r = call("GET", "/v1/identity", dev, nil); r.Code != 401 {
		t.Fatal("a session outlived its hours", r.Code)
	}
	e.logins.now = time.Now

	// An emergency token works without the provider, and its use is recorded.
	idp.Close()
	e.logins.providers = map[string]*oidc.Provider{}
	if r = call("GET", "/login?name=Example&challenge="+challengeOf(verifier), "", nil); r.Header().Get("Location") != "/#login-unavailable" {
		t.Fatal(r.Header())
	}
	for range 3 {
		if r = call("GET", "/v1/identity", b.tokens["reviewer"], nil); r.Code != 200 {
			t.Fatal(r.Body)
		}
	}
	history := call("GET", "/v1/history", b.tokens["reviewer"], nil).Body.String()
	if strings.Count(history, `"emergency-access"`) != 1 || !strings.Contains(history, `"sign-in"`) || strings.Contains(history, "synthetic-client-secret") {
		t.Fatal("wrong record of access")
	}
	for _, token := range []string{dev, reviewer} {
		if strings.Contains(history, token) {
			t.Fatal("a session token is in the history")
		}
	}
}

func TestProviderCannotRedirectTheServer(t *testing.T) {
	asked := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer elsewhere.Close()
	idp := newProvider(t)
	idp.keys = elsewhere.URL + "/keys"
	idp.claims = obj{"sub": "u1"}
	l := newLogins()
	c := Login{Name: "Example", Issuer: idp.URL, ClientID: "zonectl"}
	p, _, _, err := l.connect(c)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: idp.key, KeyID: "k1"}}, nil)
	body, _ := json.Marshal(obj{"iss": idp.URL, "aud": "zonectl", "sub": "u1", "exp": time.Now().Add(time.Minute).Unix()})
	signed, _ := key.Sign(body)
	raw, _ := signed.CompactSerialize()
	if _, err = p.Verifier(&oidc.Config{ClientID: "zonectl", SupportedSigningAlgs: loginAlgs}).Verify(t.Context(), raw); err == nil || asked {
		t.Fatal("followed the provider to another host", err, asked)
	}
}
