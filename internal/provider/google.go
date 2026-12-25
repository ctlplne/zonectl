// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

type google struct {
	*remote
	path    string
	private bool
}

const googleScope = "https://www.googleapis.com/auth/ndev.clouddns."

// newGoogle signs in with a service account key. The token address comes from
// this configuration and never from the key file.
func newGoogle(ctx context.Context, r *remote, raw []byte, c Cloud, write bool) (cloudAPI, error) {
	missing := errors.New("missing Google Cloud DNS credential")
	var cred struct {
		Type  string `json:"type"`
		Email string `json:"client_email"`
		Key   string `json:"private_key"`
		ID    string `json:"private_key_id"`
	}
	if json.Unmarshal(raw, &cred) != nil || cred.Type != "service_account" || cred.Email == "" {
		return nil, missing
	}
	block, _ := pem.Decode([]byte(cred.Key))
	if block == nil {
		return nil, missing
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, missing
	}
	target := c.TokenURL
	if target == "" {
		target = "https://oauth2.googleapis.com/token"
	}
	scope := googleScope + "readonly"
	if write {
		scope = googleScope + "readwrite"
	}
	now := time.Now().Unix()
	part := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	unsigned := part(map[string]string{"alg": "RS256", "typ": "JWT", "kid": cred.ID}) + "." + part(map[string]any{"iss": cred.Email, "scope": scope, "aud": target, "iat": now, "exp": now + 600})
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, missing
	}
	token, err := accessToken(ctx, r.name, target, r.client, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)}})
	if err != nil {
		return nil, err
	}
	r.sign = bearer(token)
	return google{r, "/dns/v1/projects/" + url.PathEscape(c.Account) + "/managedZones/", c.Private}, nil
}

func (g google) get(ctx context.Context, path string, query url.Values, out any) error {
	res, err := g.call(ctx, "GET", g.path+path, query, nil, nil)
	if err != nil {
		return err
	}
	if res.status != 200 {
		return g.problem(res)
	}
	if json.Unmarshal(res.body, out) != nil {
		return errors.New("invalid Google Cloud DNS response")
	}
	return nil
}

type googleSet struct {
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	TTL     uint32          `json:"ttl"`
	Values  []string        `json:"rrdatas"`
	Routing json.RawMessage `json:"routingPolicy,omitempty"`
}

func (g google) list(ctx context.Context, z cloudZone) ([]ddi.Record, error) {
	var zone struct{ Name, DNSName, Visibility string }
	if err := g.get(ctx, z.id, nil, &zone); err != nil {
		return nil, err
	}
	if zone.Name != z.id || dns.Fqdn(strings.ToLower(zone.DNSName)) != z.name {
		return nil, errors.New("Google Cloud DNS zone does not match this site")
	}
	if (zone.Visibility == "private") != g.private {
		return nil, errors.New("Google Cloud DNS zone visibility does not match this site")
	}
	var records []ddi.Record
	seen := map[string]bool{}
	query := url.Values{"maxResults": {"100"}}
	for {
		var page struct {
			Sets []googleSet `json:"rrsets"`
			Next string      `json:"nextPageToken"`
		}
		if err := g.get(ctx, z.id+"/rrsets", query, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Sets {
			r := ddi.Record{Name: s.Name, Type: s.Type, TTL: s.TTL, Values: s.Values}
			if len(s.Routing) > 0 && string(s.Routing) != "null" {
				r.Policy = "routing policy"
			} else if len(s.Values) == 0 {
				return nil, errors.New("invalid Google Cloud DNS record set")
			}
			records = append(records, r)
		}
		if page.Next == "" {
			return records, nil
		}
		if seen[page.Next] {
			return nil, errors.New("the zone changed during the read")
		}
		seen[page.Next] = true
		query.Set("pageToken", page.Next)
	}
}

// change sends one atomic change. Google refuses an addition that exists and a
// deletion that does not match exactly.
func (g google) change(ctx context.Context, z cloudZone, remove, add []googleSet) error {
	body, err := json.Marshal(map[string]any{"deletions": remove, "additions": add})
	if err != nil {
		return err
	}
	res, err := g.call(ctx, "POST", g.path+z.id+"/changes", nil, map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return err
	}
	switch res.status {
	case 200:
		return nil
	case http.StatusConflict, http.StatusPreconditionFailed:
		return ErrPrerequisite
	case http.StatusNotFound:
		// Google reports a missing deletion this way. The zone was just read.
		return ErrPrerequisite
	}
	return g.problem(res)
}
func googleRecord(r ddi.Record) googleSet {
	return googleSet{Name: r.Name, Type: r.Type, TTL: r.TTL, Values: r.Values}
}
func (g google) create(ctx context.Context, z cloudZone, r ddi.Record) error {
	return g.change(ctx, z, []googleSet{}, []googleSet{googleRecord(r)})
}
func (g google) replace(ctx context.Context, z cloudZone, before, after ddi.Record) error {
	var add []ddi.Record
	if len(after.Values) > 0 {
		add = append(add, after)
	}
	return g.swap(ctx, z, []ddi.Record{before}, add)
}
func (g google) swap(ctx context.Context, z cloudZone, remove, add []ddi.Record) error {
	return exactly(ctx, g, z, remove, add, func(remove, add []ddi.Record) error {
		gone, there := []googleSet{}, []googleSet{}
		for _, x := range remove {
			gone = append(gone, googleRecord(x))
		}
		for _, x := range add {
			there = append(there, googleRecord(x))
		}
		return g.change(ctx, z, gone, there)
	})
}
