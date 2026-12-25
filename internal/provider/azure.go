// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Public and private Azure zones are separate resource types with their own
// API versions.
type azure struct {
	*remote
	path, version string
	private       bool
}

func bearer(token string) func(*http.Request, []byte) error {
	return func(req *http.Request, _ []byte) error {
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
}

// accessToken exchanges a client credential or signed assertion for a token.
func accessToken(ctx context.Context, name, target string, client *http.Client, form url.Values) (string, error) {
	r := &remote{name: name + " sign-in", base: target, client: client, sign: func(*http.Request, []byte) error { return nil }}
	res, err := r.call(ctx, "POST", "", nil, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
	if err != nil {
		return "", err
	}
	var out struct {
		Token string `json:"access_token"`
		Type  string `json:"token_type"`
	}
	if res.status != 200 || json.Unmarshal(res.body, &out) != nil || out.Token == "" || !strings.EqualFold(out.Type, "Bearer") || strings.ContainsAny(out.Token, " \r\n\t") {
		return "", errors.New(name + " refused these credentials")
	}
	return out.Token, nil
}

func newAzure(ctx context.Context, r *remote, raw []byte, c Cloud) (cloudAPI, error) {
	var cred struct{ TenantID, ClientID, ClientSecret string }
	if strictJSON(raw, &cred) != nil || cred.TenantID == "" || cred.ClientID == "" || cred.ClientSecret == "" || strings.Trim(strings.ToLower(cred.TenantID), "abcdefghijklmnopqrstuvwxyz0123456789-.") != "" {
		return nil, errors.New("missing Azure DNS credential")
	}
	login := c.TokenURL
	if login == "" {
		login = "https://login.microsoftonline.com"
	}
	token, err := accessToken(ctx, r.name, trimSlash(login)+"/"+cred.TenantID+"/oauth2/v2.0/token", r.client, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {cred.ClientID}, "client_secret": {cred.ClientSecret}, "scope": {"https://management.azure.com/.default"}})
	if err != nil {
		return nil, err
	}
	r.sign = bearer(token)
	sub, group, _ := strings.Cut(c.Account, "/")
	kind, version := "dnsZones", "2018-05-01"
	if c.Private {
		kind, version = "privateDnsZones", "2020-06-01"
	}
	return azure{r, "/subscriptions/" + sub + "/resourceGroups/" + url.PathEscape(group) + "/providers/Microsoft.Network/" + kind + "/", version, c.Private}, nil
}

type azureSet struct {
	Name, Type, Etag string
	Properties       struct {
		TTL      uint32
		Metadata map[string]string
		Target   *struct{ ID string }           `json:"targetResource"`
		A        []struct{ IPv4Address string } `json:"ARecords"`
		AAAA     []struct{ IPv6Address string } `json:"AAAARecords"`
		PTR      []struct{ Ptrdname string }    `json:"PTRRecords"`
		NS       []struct{ Nsdname string }     `json:"NSRecords"`
		TXT      []struct{ Value []string }     `json:"TXTRecords"`
		CNAME    *struct{ Cname string }        `json:"CNAMERecord"`
		MX       []struct {
			Preference uint16
			Exchange   string
		} `json:"MXRecords"`
		SRV []struct {
			Priority, Weight, Port uint16
			Target                 string
		} `json:"SRVRecords"`
		SOA *struct {
			Host, Email                                                  string
			SerialNumber, RefreshTime, RetryTime, ExpireTime, MinimumTTL uint64
		} `json:"SOARecord"`
	}
}

func (s azureSet) record(zone string) (ddi.Record, error) {
	typ := s.Type[strings.LastIndex(s.Type, "/")+1:]
	name := s.Name + "." + zone
	if s.Name == "@" {
		name = zone
	}
	p := s.Properties
	r := ddi.Record{Name: name, Type: typ, TTL: p.TTL, HasComments: len(p.Metadata) > 0}
	if p.Target != nil && p.Target.ID != "" {
		r.Policy = "alias"
		return r, nil
	}
	add := func(v string) { r.Values = append(r.Values, v) }
	switch typ {
	case "A":
		for _, x := range p.A {
			add(x.IPv4Address)
		}
	case "AAAA":
		for _, x := range p.AAAA {
			add(x.IPv6Address)
		}
	case "PTR":
		for _, x := range p.PTR {
			add(dns.Fqdn(x.Ptrdname))
		}
	case "NS":
		for _, x := range p.NS {
			add(dns.Fqdn(x.Nsdname))
		}
	case "TXT":
		for _, x := range p.TXT {
			add((&dns.TXT{Txt: x.Value}).String()[len((&dns.TXT{}).Hdr.String()):])
		}
	case "CNAME":
		if p.CNAME != nil {
			add(dns.Fqdn(p.CNAME.Cname))
		}
	case "MX":
		for _, x := range p.MX {
			add(fmt.Sprintf("%d %s", x.Preference, dns.Fqdn(x.Exchange)))
		}
	case "SRV":
		for _, x := range p.SRV {
			add(fmt.Sprintf("%d %d %d %s", x.Priority, x.Weight, x.Port, dns.Fqdn(x.Target)))
		}
	case "SOA":
		if x := p.SOA; x != nil {
			add(fmt.Sprintf("%s %s %d %d %d %d %d", dns.Fqdn(x.Host), dns.Fqdn(x.Email), x.SerialNumber, x.RefreshTime, x.RetryTime, x.ExpireTime, x.MinimumTTL))
		}
	default:
		r.Policy = "content not read"
		return r, nil
	}
	if len(r.Values) == 0 {
		// Azure keeps empty record sets. They answer nothing but own the name.
		r.Policy = "empty record set"
	}
	return r, nil
}

func (a azure) list(ctx context.Context, z cloudZone) ([]ddi.Record, error) {
	if dns.Fqdn(strings.ToLower(z.id)) != z.name {
		return nil, errors.New("Azure DNS zone does not match this site")
	}
	version := url.Values{"api-version": {a.version}}
	res, err := a.call(ctx, "GET", a.path+z.id, version, nil, nil)
	if err != nil {
		return nil, err
	}
	var zone struct {
		Name       string
		Properties struct {
			ZoneType string
			Count    *int `json:"numberOfRecordSets"`
		}
	}
	if res.status != 200 {
		return nil, a.problem(res)
	}
	if json.Unmarshal(res.body, &zone) != nil || !strings.EqualFold(zone.Name, z.id) || zone.Properties.Count == nil {
		return nil, errors.New("Azure DNS zone does not match this site")
	}
	if !a.private && strings.EqualFold(zone.Properties.ZoneType, "Private") {
		return nil, errors.New("Azure DNS zone visibility does not match this site")
	}
	// Every type is listed under /all for public and /ALL for private zones.
	path := a.path + z.id + "/all"
	if a.private {
		path = a.path + z.id + "/ALL"
	}
	var records []ddi.Record
	query := version
	for pages := 0; ; pages++ {
		res, err := a.call(ctx, "GET", path, query, nil, nil)
		if err != nil {
			return nil, err
		}
		if res.status != 200 {
			return nil, a.problem(res)
		}
		var page struct {
			Value []azureSet
			Next  string `json:"nextLink"`
		}
		if json.Unmarshal(res.body, &page) != nil {
			return nil, errors.New("invalid Azure DNS response")
		}
		for _, s := range page.Value {
			r, err := s.record(z.name)
			if err != nil {
				return nil, err
			}
			records = append(records, r)
		}
		if page.Next == "" {
			break
		}
		// Take only the query from the link, so a token cannot follow it elsewhere.
		next, err := url.Parse(page.Next)
		if err != nil || pages > 500 || next.Query().Encode() == query.Encode() {
			return nil, errors.New("invalid Azure DNS response")
		}
		query = next.Query()
		query.Set("api-version", a.version)
	}
	if len(records) != *zone.Properties.Count {
		return nil, errors.New("the zone changed during the read")
	}
	return records, nil
}

func (a azure) target(z cloudZone, r ddi.Record) string {
	name := "@"
	if r.Name != z.name {
		name = strings.TrimSuffix(r.Name, "."+z.name)
	}
	return a.path + z.id + "/" + r.Type + "/" + url.PathEscape(name)
}

func (a azure) put(ctx context.Context, z cloudZone, r ddi.Record, condition map[string]string) error {
	list := []map[string]string{}
	field, key := "ARecords", "ipv4Address"
	if r.Type == "PTR" {
		field, key = "PTRRecords", "ptrdname"
	}
	ttl := "TTL"
	if a.private {
		field, ttl = strings.ToLower(field[:len(field)-7])+"Records", "ttl"
	}
	for _, v := range r.Values {
		list = append(list, map[string]string{key: strings.TrimSuffix(v, ".")})
	}
	body, err := json.Marshal(map[string]any{"properties": map[string]any{ttl: r.TTL, field: list}})
	if err != nil {
		return err
	}
	condition["Content-Type"] = "application/json"
	res, err := a.call(ctx, "PUT", a.target(z, r), url.Values{"api-version": {a.version}}, condition, body)
	if err != nil {
		return err
	}
	return a.accepted(res)
}
func (a azure) accepted(res reply) error {
	switch res.status {
	case 200, 201, 204:
		return nil
	case http.StatusPreconditionFailed, http.StatusConflict:
		return ErrPrerequisite
	}
	return a.problem(res)
}
func (a azure) create(ctx context.Context, z cloudZone, r ddi.Record) error {
	return a.put(ctx, z, r, map[string]string{"If-None-Match": "*"})
}

// replace reads the set and its entity tag together. Azure refuses the write if
// the tag changed after that read.
func (a azure) replace(ctx context.Context, z cloudZone, before, after ddi.Record) error {
	version := url.Values{"api-version": {a.version}}
	res, err := a.call(ctx, "GET", a.target(z, before), version, nil, nil)
	if err != nil {
		return err
	}
	if res.status == http.StatusNotFound {
		return ErrPrerequisite
	}
	if res.status != 200 {
		return a.problem(res)
	}
	var s azureSet
	if json.Unmarshal(res.body, &s) != nil || s.Etag == "" || s.Etag == "*" || !strings.Contains(s.Type, "/") {
		return errors.New("invalid Azure DNS response")
	}
	now, err := s.record(z.name)
	if err != nil {
		return err
	}
	if now.Name != before.Name || now.Type != before.Type || now.TTL != before.TTL || now.Policy != "" || now.HasComments || !ddi.SameSet(now.Values, before.Values) {
		return ErrPrerequisite
	}
	if len(after.Values) > 0 {
		return a.put(ctx, z, after, map[string]string{"If-Match": s.Etag})
	}
	res, err = a.call(ctx, "DELETE", a.target(z, before), version, map[string]string{"If-Match": s.Etag}, nil)
	if err != nil {
		return err
	}
	return a.accepted(res)
}
