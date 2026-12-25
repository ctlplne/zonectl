// SPDX-License-Identifier: BUSL-1.1

// Package standin imitates the parts of four cloud DNS APIs that zonectl uses.
// It was written from public documentation by the authors of the adapters, so
// it checks adapter logic only. It is never part of the zonectl binary.
package standin

import (
	"cmp"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Set struct {
	Name, Type string
	TTL        uint32
	Values     []string
	Policy     string // alias, weighted or proxied
	Note       string // tags or metadata
}

// equal is as strict about values as a provider may be. Names have no case.
func (s Set) equal(o Set) bool {
	a, b := slices.Clone(s.Values), slices.Clone(o.Values)
	slices.Sort(a)
	slices.Sort(b)
	return strings.EqualFold(s.Name, o.Name) && s.Type == o.Type && s.TTL == o.TTL && slices.Equal(a, b)
}

// Store keeps the records. Apply runs after every condition was checked.
type Store interface {
	List(zone string) ([]Set, error)
	Apply(zone string, remove, add []Set) error
}

type Memory struct {
	mu    sync.Mutex
	Zones map[string][]Set
}

func (m *Memory) List(zone string) ([]Set, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.Zones[zone]), nil
}
func (m *Memory) Apply(zone string, remove, add []Set) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Zones[zone] = append(slices.DeleteFunc(m.Zones[zone], func(s Set) bool {
		return slices.ContainsFunc(remove, func(r Set) bool { return strings.EqualFold(r.Name, s.Name) && r.Type == s.Type })
	}), add...)
	return nil
}

// Account is one caller. Azure uses ID and Secret, Route 53 the key pair,
// Google the public key and Cloudflare the secret as its token.
type Account struct {
	ID, Secret string
	Public     *rsa.PublicKey
	Write      bool
}

type Server struct {
	Provider string
	Zones    map[string]string // provider identifier to zone name
	Private  bool
	Accounts []Account
	Store    Store
	PageSize int
	// Before runs ahead of a write's conditions. An error answers 503.
	Before func(typ string) error
	// After runs once a write is stored. True drops the response.
	After func(typ string) bool
	// Tamper may change a list page.
	Tamper func(page int, sets []Set) []Set
	// Throttle is the number of reads to refuse before answering.
	Throttle int

	mu     sync.Mutex
	tokens map[string]Account
	Writes int
}

// Set changes the server between requests.
func (s *Server) Set(change func(*Server)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

type failure struct {
	status  int
	code    string
	message string
}

func (f failure) Error() string { return f.code }

var errDropped = errors.New("dropped")

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return
	}
	if strings.HasPrefix(r.URL.Path, "/signin/") {
		s.signIn(w, r, body)
		return
	}
	who, ok := s.authenticate(r, body)
	if !ok {
		s.fail(w, failure{403, "AccessDenied", "bad credentials"})
		return
	}
	if r.Method != http.MethodGet && !who.Write {
		s.fail(w, failure{403, "AccessDenied", "read-only credentials"})
		return
	}
	if r.Method == http.MethodGet && s.Throttle > 0 {
		s.Throttle--
		w.Header().Set("Retry-After", "0")
		if s.Provider == "route53" {
			s.fail(w, failure{400, "Throttling", "Rate exceeded"})
		} else {
			s.fail(w, failure{429, "TooManyRequests", "slow down"})
		}
		return
	}
	switch s.Provider {
	case "route53":
		err = s.route53(w, r, body)
	case "azure":
		err = s.azure(w, r, body)
	case "google":
		err = s.google(w, r, body)
	case "cloudflare":
		err = s.cloudflare(w, r)
	}
	var f failure
	switch {
	case errors.Is(err, errDropped):
		panic(http.ErrAbortHandler)
	case errors.As(err, &f):
		s.fail(w, f)
	case err != nil:
		s.fail(w, failure{500, "InternalError", err.Error()})
	}
}

func (s *Server) fail(w http.ResponseWriter, f failure) {
	if s.Provider == "route53" {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(f.status)
		if f.code == "InvalidChangeBatch" {
			fmt.Fprintf(w, `<?xml version="1.0"?><InvalidChangeBatch xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Messages><Message>%s</Message></Messages></InvalidChangeBatch>`, f.message)
			return
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>`, f.code, f.message)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	json.NewEncoder(w).Encode(map[string]any{"success": false, "error": map[string]any{"code": f.code, "message": f.message}})
}

func answer(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(v)
}

// ---- Credentials

func (s *Server) signIn(w http.ResponseWriter, r *http.Request, body []byte) {
	form, err := url.ParseQuery(string(body))
	refuse := func() { answer(w, 401, map[string]string{"error": "invalid_client"}) }
	if err != nil || r.Method != http.MethodPost {
		refuse()
		return
	}
	for _, a := range s.Accounts {
		switch s.Provider {
		case "azure":
			if form.Get("grant_type") != "client_credentials" || form.Get("client_id") != a.ID || form.Get("client_secret") != a.Secret || form.Get("scope") != "https://management.azure.com/.default" {
				continue
			}
		case "google":
			scope, ok := assertion(form.Get("assertion"), a, "http://"+r.Host+r.URL.Path)
			if !ok || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				continue
			}
			a.Write = a.Write && strings.HasSuffix(scope, "readwrite")
		default:
			continue
		}
		token := rand.Text()
		if s.tokens == nil {
			s.tokens = map[string]Account{}
		}
		s.tokens[token] = a
		answer(w, 200, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 3599})
		return
	}
	refuse()
}

func assertion(jwt string, a Account, audience string) (string, bool) {
	part := strings.Split(jwt, ".")
	if len(part) != 3 || a.Public == nil {
		return "", false
	}
	signature, err := base64.RawURLEncoding.DecodeString(part[2])
	digest := sha256.Sum256([]byte(part[0] + "." + part[1]))
	if err != nil || rsa.VerifyPKCS1v15(a.Public, crypto.SHA256, digest[:], signature) != nil {
		return "", false
	}
	raw, _ := base64.RawURLEncoding.DecodeString(part[1])
	var claim struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	now := time.Now().Unix()
	if json.Unmarshal(raw, &claim) != nil || claim.Iss != a.ID || claim.Aud != audience || claim.Exp <= now || claim.Iat > now+60 || claim.Exp-claim.Iat > 3600 {
		return "", false
	}
	return claim.Scope, true
}

func (s *Server) authenticate(r *http.Request, body []byte) (Account, bool) {
	auth := r.Header.Get("Authorization")
	if s.Provider == "route53" {
		return s.signature(r, body, auth)
	}
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return Account{}, false
	}
	if s.Provider == "cloudflare" {
		for _, a := range s.Accounts {
			if a.Secret == token {
				return a, true
			}
		}
		return Account{}, false
	}
	a, ok := s.tokens[token]
	return a, ok
}

// signature checks AWS Signature Version 4 from the request as received.
func (s *Server) signature(r *http.Request, body []byte, auth string) (Account, bool) {
	fields := map[string]string{}
	rest, ok := strings.CutPrefix(auth, "AWS4-HMAC-SHA256 ")
	for _, f := range strings.Split(rest, ", ") {
		k, v, _ := strings.Cut(f, "=")
		fields[k] = v
	}
	cred := strings.Split(fields["Credential"], "/")
	stamp := r.Header.Get("X-Amz-Date")
	at, err := time.Parse("20060102T150405Z", stamp)
	if !ok || len(cred) != 5 || err != nil || time.Since(at).Abs() > 5*time.Minute || cred[1] != stamp[:8] || cred[2] != "us-east-1" || cred[3] != "route53" {
		return Account{}, false
	}
	names := strings.Split(fields["SignedHeaders"], ";")
	if !slices.Contains(names, "host") || !slices.Contains(names, "x-amz-date") {
		return Account{}, false
	}
	var headers strings.Builder
	for _, n := range names {
		v := r.Header.Get(n)
		if n == "host" {
			v = r.Host
		}
		headers.WriteString(n + ":" + strings.TrimSpace(v) + "\n")
	}
	var query []string
	for k, vs := range r.URL.Query() {
		for _, v := range vs {
			query = append(query, strings.ReplaceAll(url.QueryEscape(k), "+", "%20")+"="+strings.ReplaceAll(url.QueryEscape(v), "+", "%20"))
		}
	}
	slices.Sort(query)
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	sign := func(k []byte, v string) []byte { h := hmac.New(sha256.New, k); io.WriteString(h, v); return h.Sum(nil) }
	canonical := r.Method + "\n" + r.URL.EscapedPath() + "\n" + strings.Join(query, "&") + "\n" + headers.String() + "\n" + fields["SignedHeaders"] + "\n" + hash(body)
	for _, a := range s.Accounts {
		if a.ID != cred[0] {
			continue
		}
		k := []byte("AWS4" + a.Secret)
		for _, v := range cred[1:] {
			k = sign(k, v)
		}
		want := hex.EncodeToString(sign(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+strings.Join(cred[1:], "/")+"\n"+hash([]byte(canonical))))
		return a, hmac.Equal([]byte(want), []byte(fields["Signature"]))
	}
	return Account{}, false
}

// ---- Shared zone handling

func (s *Server) zone(id string) (string, error) {
	if z, ok := s.Zones[id]; ok {
		return z, nil
	}
	return "", failure{404, "NoSuchHostedZone", "no such zone"}
}

func (s *Server) sorted(zone string) ([]Set, error) {
	sets, err := s.Store.List(zone)
	slices.SortStableFunc(sets, func(a, b Set) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type)) })
	return sets, err
}

// page returns one page and the offset of the next, or zero at the end.
func (s *Server) page(sets []Set, from int) ([]Set, int) {
	size := s.PageSize
	if size == 0 {
		size = 100
	}
	end := min(from+size, len(sets))
	out := slices.Clone(sets[min(from, end):end])
	if s.Tamper != nil {
		out = s.Tamper(from/size, out)
	}
	if end < len(sets) {
		return out, end
	}
	return out, 0
}

// write checks each condition against current records, then stores the change.
func (s *Server) write(zone string, remove, add []Set, refuse failure) error {
	typ := ""
	for _, x := range append(slices.Clone(remove), add...) {
		typ = x.Type
	}
	if s.Before != nil {
		if err := s.Before(typ); err != nil {
			return failure{503, "ServiceUnavailable", err.Error()}
		}
	}
	now, err := s.Store.List(zone)
	if err != nil {
		return err
	}
	same := func(a Set) func(Set) bool {
		return func(b Set) bool { return strings.EqualFold(a.Name, b.Name) && a.Type == b.Type }
	}
	for _, x := range remove {
		i := slices.IndexFunc(now, same(x))
		if i < 0 || !now[i].equal(x) || now[i].Policy != "" {
			refuse.message = "record set does not match"
			return refuse
		}
		now = slices.Delete(slices.Clone(now), i, i+1)
	}
	for _, x := range add {
		if slices.ContainsFunc(now, func(b Set) bool {
			return strings.EqualFold(b.Name, x.Name) && (b.Type == x.Type || b.Type == "CNAME" || x.Type == "CNAME")
		}) {
			refuse.message = "record set already exists"
			return refuse
		}
	}
	if err := s.Store.Apply(zone, remove, add); err != nil {
		return err
	}
	s.Writes++
	if s.After != nil && s.After(typ) {
		return errDropped
	}
	return nil
}

// ---- Route 53

type r53Values struct {
	Value string
}
type r53Alias struct {
	HostedZoneId, DNSName string
	EvaluateTargetHealth  bool
}
type r53Set struct {
	Name, Type      string
	SetIdentifier   string `xml:",omitempty"`
	Weight          *int   `xml:",omitempty"`
	TTL             *uint32
	ResourceRecords *struct{ ResourceRecord []r53Values } `xml:",omitempty"`
	AliasTarget     *r53Alias                             `xml:",omitempty"`
}

func (s *Server) route53(w http.ResponseWriter, r *http.Request, body []byte) error {
	rest, ok := strings.CutPrefix(r.URL.Path, "/2013-04-01/hostedzone/")
	id, tail, _ := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	zone, err := s.zone(id)
	if !ok || err != nil {
		return failure{404, "NoSuchHostedZone", "no such zone"}
	}
	w.Header().Set("Content-Type", "text/xml")
	const space = "https://route53.amazonaws.com/doc/2013-04-01/"
	switch {
	case r.Method == "GET" && tail == "":
		fmt.Fprintf(w, `<?xml version="1.0"?><GetHostedZoneResponse xmlns="%s"><HostedZone><Id>/hostedzone/%s</Id><Name>%s</Name><CallerReference>x</CallerReference><Config><PrivateZone>%t</PrivateZone></Config><ResourceRecordSetCount>1</ResourceRecordSetCount></HostedZone></GetHostedZoneResponse>`, space, id, zone, s.Private)
		return nil
	case r.Method == "GET" && tail == "rrset":
		sets, err := s.sorted(zone)
		if err != nil {
			return err
		}
		q, from := r.URL.Query(), 0
		if q.Get("name") != "" {
			from = slices.IndexFunc(sets, func(x Set) bool {
				return escape(x.Name) == q.Get("name") && x.Type == q.Get("type") && (q.Get("identifier") == "" || x.Note == q.Get("identifier"))
			})
			if from < 0 {
				return failure{400, "InvalidInput", "no such start record"}
			}
		}
		list, next := s.page(sets, from)
		out := struct {
			XMLName              xml.Name `xml:"ListResourceRecordSetsResponse"`
			Space                string   `xml:"xmlns,attr"`
			ResourceRecordSets   struct{ ResourceRecordSet []r53Set }
			IsTruncated          bool
			NextRecordName       string `xml:",omitempty"`
			NextRecordType       string `xml:",omitempty"`
			NextRecordIdentifier string `xml:",omitempty"`
			MaxItems             int
		}{Space: space, MaxItems: 300, IsTruncated: next > 0}
		if next > 0 {
			out.NextRecordName, out.NextRecordType = escape(sets[next].Name), sets[next].Type
			if sets[next].Policy == "weighted" {
				out.NextRecordIdentifier = sets[next].Note
			}
		}
		for _, x := range list {
			e := r53Set{Name: escape(x.Name), Type: x.Type}
			if x.Policy == "alias" {
				e.AliasTarget = &r53Alias{"Z2", "target.example.", false}
			} else {
				ttl := x.TTL
				e.TTL = &ttl
				e.ResourceRecords = &struct{ ResourceRecord []r53Values }{}
				for _, v := range x.Values {
					e.ResourceRecords.ResourceRecord = append(e.ResourceRecords.ResourceRecord, r53Values{v})
				}
			}
			if x.Policy == "weighted" {
				one := 1
				e.SetIdentifier, e.Weight = x.Note, &one
			}
			out.ResourceRecordSets.ResourceRecordSet = append(out.ResourceRecordSets.ResourceRecordSet, e)
		}
		io.WriteString(w, xml.Header)
		return xml.NewEncoder(w).Encode(out)
	case r.Method == "POST" && tail == "rrset":
		var in struct {
			XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
			Changes []struct {
				Action string
				Set    r53Set `xml:"ResourceRecordSet"`
			} `xml:"ChangeBatch>Changes>Change"`
		}
		if err := xml.Unmarshal(body, &in); err != nil || len(in.Changes) == 0 {
			return failure{400, "InvalidInput", "malformed change"}
		}
		var remove, add []Set
		for _, c := range in.Changes {
			if c.Set.TTL == nil || c.Set.ResourceRecords == nil || c.Set.SetIdentifier != "" {
				return failure{400, "InvalidInput", "unsupported change"}
			}
			x := Set{Name: c.Set.Name, Type: c.Set.Type, TTL: *c.Set.TTL}
			for _, v := range c.Set.ResourceRecords.ResourceRecord {
				x.Values = append(x.Values, v.Value)
			}
			switch c.Action {
			case "CREATE":
				add = append(add, x)
			case "DELETE":
				remove = append(remove, x)
			default:
				return failure{400, "InvalidInput", "unconditional change"}
			}
		}
		if err := s.write(zone, remove, add, failure{400, "InvalidChangeBatch", ""}); err != nil {
			return err
		}
		fmt.Fprintf(w, `<?xml version="1.0"?><ChangeResourceRecordSetsResponse xmlns="%s"><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status><SubmittedAt>%s</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>`, space, time.Now().UTC().Format(time.RFC3339))
		return nil
	}
	return failure{404, "InvalidInput", "unknown action"}
}

func escape(name string) string { return strings.ReplaceAll(name, "*", `\052`) }

// ---- Azure DNS

func (s *Server) azure(w http.ResponseWriter, r *http.Request, body []byte) error {
	kind, version, aField, pField, ttlField := "dnsZones", "2018-05-01", "ARecords", "PTRRecords", "TTL"
	if s.Private {
		kind, version, aField, pField, ttlField = "privateDnsZones", "2020-06-01", "aRecords", "ptrRecords", "ttl"
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/subscriptions/sub-1/resourceGroups/dns-rg/providers/Microsoft.Network/"+kind+"/")
	if !ok || r.URL.Query().Get("api-version") != version {
		return failure{404, "ResourceNotFound", "wrong path or api-version"}
	}
	part := strings.Split(rest, "/")
	zone, err := s.zone(part[0])
	if err != nil {
		return err
	}
	sets, err := s.sorted(zone)
	if err != nil {
		return err
	}
	relative := func(name string) string {
		if name == zone {
			return "@"
		}
		return strings.TrimSuffix(name, "."+zone)
	}
	tag := func(x Set) string { b, _ := json.Marshal(x); h := sha256.Sum256(b); return hex.EncodeToString(h[:16]) }
	show := func(x Set) map[string]any {
		p := map[string]any{ttlField: x.TTL, "fqdn": x.Name}
		if x.Note != "" {
			p["metadata"] = map[string]string{"owner": x.Note}
		}
		each := func(f func(string) any) []any {
			out := []any{}
			for _, v := range x.Values {
				out = append(out, f(v))
			}
			return out
		}
		switch {
		case x.Policy == "alias":
			p["targetResource"] = map[string]string{"id": "/subscriptions/sub-1/x"}
		case x.Type == "A":
			p[aField] = each(func(v string) any { return map[string]string{"ipv4Address": v} })
		case x.Type == "PTR":
			p[pField] = each(func(v string) any { return map[string]string{"ptrdname": strings.TrimSuffix(v, ".")} })
		case x.Type == "NS":
			p["NSRecords"] = each(func(v string) any { return map[string]string{"nsdname": v} })
		case x.Type == "TXT":
			p["TXTRecords"] = each(func(v string) any { return map[string]any{"value": []string{strings.Trim(v, `"`)}} })
		case x.Type == "CNAME":
			p["CNAMERecord"] = map[string]string{"cname": x.Values[0]}
		case x.Type == "SOA":
			f := strings.Fields(x.Values[0])
			n := func(i int) int { v, _ := strconv.Atoi(f[i]); return v }
			p["SOARecord"] = map[string]any{"host": f[0], "email": f[1], "serialNumber": n(2), "refreshTime": n(3), "retryTime": n(4), "expireTime": n(5), "minimumTTL": n(6)}
		}
		return map[string]any{"name": relative(x.Name), "type": "Microsoft.Network/" + kind + "/" + x.Type, "etag": tag(x), "properties": p}
	}
	switch {
	case r.Method == "GET" && len(part) == 1:
		zoneType := "Public"
		if s.Private {
			zoneType = "Private"
		}
		return answer(w, 200, map[string]any{"name": part[0], "properties": map[string]any{"numberOfRecordSets": len(sets), "zoneType": zoneType}})
	case r.Method == "GET" && len(part) == 2 && (part[1] == "all" && !s.Private || part[1] == "ALL" && s.Private):
		from, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
		list, next := s.page(sets, from)
		value := []any{}
		for _, x := range list {
			value = append(value, show(x))
		}
		out := map[string]any{"value": value}
		if next > 0 {
			// A hostile host here must not receive the token.
			out["nextLink"] = "https://198.51.100.1" + r.URL.Path + "?api-version=" + version + "&$skiptoken=" + strconv.Itoa(next)
		}
		return answer(w, 200, out)
	case len(part) == 3:
		name := part[2] + "." + zone
		if part[2] == "@" {
			name = zone
		}
		i := slices.IndexFunc(sets, func(x Set) bool { return strings.EqualFold(x.Name, name) && x.Type == part[1] })
		refuse := failure{412, "PreconditionFailed", ""}
		switch r.Method {
		case "GET":
			if i < 0 {
				return failure{404, "NotFound", "no such record set"}
			}
			return answer(w, 200, show(sets[i]))
		case "DELETE":
			// Look again after the fault hook, as a real service would.
			return s.tagged(w, zone, name, part[1], r.Header.Get("If-Match"), tag, nil, refuse)
		case "PUT":
			var in struct{ Properties map[string]json.RawMessage }
			var ttl uint32
			field, key := aField, "ipv4Address"
			if part[1] == "PTR" {
				field, key = pField, "ptrdname"
			}
			var values []map[string]string
			if json.Unmarshal(body, &in) != nil || json.Unmarshal(in.Properties[ttlField], &ttl) != nil || json.Unmarshal(in.Properties[field], &values) != nil || ttl == 0 || len(values) == 0 {
				return failure{400, "BadRequest", "malformed record set"}
			}
			x := Set{Name: name, Type: part[1], TTL: ttl}
			for _, v := range values {
				value := v[key]
				if part[1] == "PTR" {
					value += "."
				}
				x.Values = append(x.Values, value)
			}
			if r.Header.Get("If-None-Match") == "*" {
				if err := s.write(zone, nil, []Set{x}, refuse); err != nil {
					return err
				}
				return answer(w, 201, show(x))
			}
			return s.tagged(w, zone, name, part[1], r.Header.Get("If-Match"), tag, &x, refuse)
		}
	}
	return failure{404, "NotFound", "unknown action"}
}

func (s *Server) tagged(w http.ResponseWriter, zone, name, typ, match string, tag func(Set) string, after *Set, refuse failure) error {
	if match == "" || match == "*" {
		return failure{400, "BadRequest", "unconditional change"}
	}
	sets, err := s.Store.List(zone)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(sets, func(x Set) bool { return strings.EqualFold(x.Name, name) && x.Type == typ })
	if i < 0 || tag(sets[i]) != match {
		return refuse
	}
	var add []Set
	if after != nil {
		add = []Set{*after}
	}
	if err := s.write(zone, []Set{sets[i]}, add, refuse); err != nil {
		return err
	}
	w.WriteHeader(200)
	return nil
}

// ---- Google Cloud DNS

type googleSet struct {
	Kind    string         `json:"kind,omitempty"`
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	TTL     uint32         `json:"ttl"`
	Values  []string       `json:"rrdatas,omitempty"`
	Routing map[string]any `json:"routingPolicy,omitempty"`
}

func (s *Server) google(w http.ResponseWriter, r *http.Request, body []byte) error {
	rest, ok := strings.CutPrefix(r.URL.Path, "/dns/v1/projects/project-1/managedZones/")
	id, tail, _ := strings.Cut(rest, "/")
	zone, err := s.zone(id)
	if !ok || err != nil {
		return failure{404, "notFound", "no such zone"}
	}
	switch {
	case r.Method == "GET" && tail == "":
		visibility := "public"
		if s.Private {
			visibility = "private"
		}
		return answer(w, 200, map[string]any{"kind": "dns#managedZone", "name": id, "dnsName": zone, "visibility": visibility})
	case r.Method == "GET" && tail == "rrsets":
		sets, err := s.sorted(zone)
		if err != nil {
			return err
		}
		from, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))
		list, next := s.page(sets, from)
		out := []googleSet{}
		for _, x := range list {
			g := googleSet{"dns#resourceRecordSet", x.Name, x.Type, x.TTL, x.Values, nil}
			if x.Policy != "" {
				g.Values, g.Routing = nil, map[string]any{"wrr": map[string]any{}}
			}
			out = append(out, g)
		}
		reply := map[string]any{"kind": "dns#resourceRecordSetsListResponse", "rrsets": out}
		if next > 0 {
			reply["nextPageToken"] = strconv.Itoa(next)
		}
		return answer(w, 200, reply)
	case r.Method == "POST" && tail == "changes":
		var in struct{ Additions, Deletions []googleSet }
		if json.Unmarshal(body, &in) != nil || len(in.Additions)+len(in.Deletions) == 0 {
			return failure{400, "invalid", "malformed change"}
		}
		sets := func(list []googleSet) []Set {
			var out []Set
			for _, g := range list {
				out = append(out, Set{Name: g.Name, Type: g.Type, TTL: g.TTL, Values: g.Values})
			}
			return out
		}
		refuse := failure{409, "alreadyExists", ""}
		if len(in.Deletions) > 0 {
			refuse = failure{412, "conditionNotMet", ""}
		}
		if err := s.write(zone, sets(in.Deletions), sets(in.Additions), refuse); err != nil {
			return err
		}
		return answer(w, 200, map[string]any{"kind": "dns#change", "id": "1", "status": "pending"})
	}
	return failure{404, "notFound", "unknown action"}
}

// ---- Cloudflare

func (s *Server) cloudflare(w http.ResponseWriter, r *http.Request) error {
	rest, ok := strings.CutPrefix(r.URL.Path, "/zones/")
	id, tail, _ := strings.Cut(rest, "/")
	zone, err := s.zone(id)
	if !ok || err != nil || r.Method != "GET" {
		return failure{404, "7003", "no such object"}
	}
	if tail == "" {
		return answer(w, 200, map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": id, "name": strings.TrimSuffix(zone, "."), "status": "active"}})
	}
	sets, err := s.sorted(zone)
	if err != nil || tail != "dns_records" {
		return failure{404, "7003", "no such object"}
	}
	// Cloudflare has one object for each value and does not list the SOA.
	var flat []Set
	for _, x := range sets {
		for _, v := range x.Values {
			if x.Type != "SOA" {
				flat = append(flat, Set{x.Name, x.Type, x.TTL, []string{v}, x.Policy, x.Note})
			}
		}
	}
	size := s.PageSize
	if size == 0 {
		size = 100
	}
	number, _ := strconv.Atoi(r.URL.Query().Get("page"))
	list, _ := s.page(flat, max(number-1, 0)*size)
	result := []any{}
	for i, x := range list {
		value := strings.TrimSuffix(x.Values[0], ".")
		o := map[string]any{"id": fmt.Sprintf("%032d", (number-1)*size+i+1), "name": strings.TrimSuffix(x.Name, "."), "type": x.Type, "content": value, "ttl": x.TTL, "proxied": x.Policy == "proxied", "comment": nil, "tags": []string{}}
		if x.Note != "" {
			o["comment"] = x.Note
		}
		if x.Type == "MX" {
			prio, host, _ := strings.Cut(value, " ")
			n, _ := strconv.Atoi(prio)
			o["priority"], o["content"] = n, host
		}
		result = append(result, o)
	}
	pages := (len(flat) + size - 1) / size
	return answer(w, 200, map[string]any{"success": true, "errors": []any{}, "result": result, "result_info": map[string]int{"page": number, "per_page": size, "count": len(result), "total_count": len(flat), "total_pages": pages}})
}
