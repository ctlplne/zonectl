// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

const route53API = "/2013-04-01/hostedzone/"
const route53XML = "https://route53.amazonaws.com/doc/2013-04-01/"

type route53 struct {
	*remote
	private bool
}

type awsKey struct{ AccessKeyID, SecretAccessKey, SessionToken string }

func newRoute53(r *remote, raw []byte, private bool) (cloudAPI, error) {
	var key awsKey
	if strictJSON(raw, &key) != nil || len(key.AccessKeyID) < 16 || len(key.SecretAccessKey) < 16 || strings.ContainsAny(key.AccessKeyID+key.SecretAccessKey+key.SessionToken, " \r\n\t") {
		return nil, errors.New("missing Route 53 credential")
	}
	r.sign = func(req *http.Request, body []byte) error {
		key.sign(req, body, "us-east-1", "route53", time.Now().UTC())
		return nil
	}
	r.throttled = func(out reply) bool {
		code := awsError(out)
		return out.status == 400 && (code == "Throttling" || code == "ThrottlingException" || code == "PriorRequestNotComplete")
	}
	return route53{r, private}, nil
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// sign adds an AWS Signature Version 4 authorization header.
func (k awsKey) sign(req *http.Request, body []byte, region, service string, now time.Time) {
	stamp, day := now.Format("20060102T150405Z"), now.Format("20060102")
	req.Header.Set("X-Amz-Date", stamp)
	names := "host;x-amz-date"
	headers := "host:" + req.URL.Host + "\nx-amz-date:" + stamp + "\n"
	if k.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", k.SessionToken)
		names += ";x-amz-security-token"
		headers += "x-amz-security-token:" + k.SessionToken + "\n"
	}
	query := strings.ReplaceAll(req.URL.Query().Encode(), "+", "%20")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	request := strings.Join([]string{req.Method, path, query, headers, names, sum(body)}, "\n")
	scope := strings.Join([]string{day, region, service, "aws4_request"}, "/")
	signing := mac(mac(mac(mac([]byte("AWS4"+k.SecretAccessKey), day), region), service), "aws4_request")
	signature := hex.EncodeToString(mac(signing, strings.Join([]string{"AWS4-HMAC-SHA256", stamp, scope, sum([]byte(request))}, "\n")))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+k.AccessKeyID+"/"+scope+", SignedHeaders="+names+", Signature="+signature)
}

func awsError(out reply) string {
	var e struct {
		Code   string `xml:"Error>Code"`
		Direct string `xml:"Code"`
	}
	xml.Unmarshal(out.body, &e)
	if e.Code == "" && strings.Contains(string(out.body), "<InvalidChangeBatch") {
		return "InvalidChangeBatch"
	}
	if e.Code == "" {
		return e.Direct
	}
	return e.Code
}

type route53Set struct {
	Name, Type    string
	SetIdentifier string `xml:",omitempty"`
	TTL           *uint32
	Values        []string  `xml:"ResourceRecords>ResourceRecord>Value"`
	Alias         *struct{} `xml:"AliasTarget"`
	HealthCheck   string    `xml:"HealthCheckId,omitempty"`
	Policy        string    `xml:"TrafficPolicyInstanceId,omitempty"`
}

// awsName decodes the \ooo escapes that Route 53 uses, such as \052 for *.
func awsName(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (r route53) get(ctx context.Context, path string, query url.Values, out any) error {
	res, err := r.call(ctx, "GET", route53API+path, query, nil, nil)
	if err != nil {
		return err
	}
	if res.status != 200 {
		return r.problem(res)
	}
	if xml.Unmarshal(res.body, out) != nil {
		return errors.New("invalid Route 53 response")
	}
	return nil
}

func (r route53) list(ctx context.Context, z cloudZone) ([]ddi.Record, error) {
	var zone struct {
		XMLName xml.Name `xml:"GetHostedZoneResponse"`
		ID      string   `xml:"HostedZone>Id"`
		Name    string   `xml:"HostedZone>Name"`
		Private bool     `xml:"HostedZone>Config>PrivateZone"`
	}
	if err := r.get(ctx, z.id, nil, &zone); err != nil {
		return nil, err
	}
	if strings.TrimPrefix(zone.ID, "/hostedzone/") != z.id || dns.Fqdn(strings.ToLower(awsName(zone.Name))) != z.name {
		return nil, errors.New("Route 53 zone does not match this site")
	}
	if zone.Private != r.private {
		return nil, errors.New("Route 53 zone visibility does not match this site")
	}
	var records []ddi.Record
	query := url.Values{"maxitems": {"300"}}
	last := ""
	for {
		var page struct {
			XMLName   xml.Name     `xml:"ListResourceRecordSetsResponse"`
			Sets      []route53Set `xml:"ResourceRecordSets>ResourceRecordSet"`
			Truncated bool         `xml:"IsTruncated"`
			Name      string       `xml:"NextRecordName"`
			Type      string       `xml:"NextRecordType"`
			ID        string       `xml:"NextRecordIdentifier"`
		}
		if err := r.get(ctx, z.id+"/rrset", query, &page); err != nil {
			return nil, err
		}
		for _, s := range page.Sets {
			x := ddi.Record{Name: awsName(s.Name), Type: s.Type, Values: s.Values}
			if s.TTL != nil {
				x.TTL = *s.TTL
			}
			switch {
			case s.Alias != nil:
				x.Policy = "alias"
			case s.SetIdentifier != "":
				x.Policy = "routing policy " + s.SetIdentifier
			case s.Policy != "":
				x.Policy = "traffic policy"
			case s.HealthCheck != "":
				x.Policy = "health check"
			case s.TTL == nil || len(s.Values) == 0:
				return nil, errors.New("invalid Route 53 record set")
			}
			records = append(records, x)
		}
		if !page.Truncated {
			return records, nil
		}
		next := page.Name + " " + page.Type + " " + page.ID
		if page.Name == "" || page.Type == "" || next == last || len(page.Sets) == 0 {
			return nil, errors.New("the zone changed during the read")
		}
		last = next
		query = url.Values{"maxitems": {"300"}, "name": {page.Name}, "type": {page.Type}}
		if page.ID != "" {
			query.Set("identifier", page.ID)
		}
	}
}

type route53Value struct{ Value string }
type route53Change struct {
	Action string
	Set    struct {
		Name, Type string
		TTL        uint32
		Values     []route53Value `xml:"ResourceRecords>ResourceRecord"`
	} `xml:"ResourceRecordSet"`
}

// change sends one batch. Route 53 applies all of it or none. CREATE fails if
// the set exists. DELETE fails unless its TTL and every value match.
func (r route53) change(ctx context.Context, z cloudZone, actions ...route53Change) error {
	body, err := xml.Marshal(struct {
		XMLName xml.Name        `xml:"ChangeResourceRecordSetsRequest"`
		Space   string          `xml:"xmlns,attr"`
		Changes []route53Change `xml:"ChangeBatch>Changes>Change"`
	}{Space: route53XML, Changes: actions})
	if err != nil {
		return err
	}
	res, err := r.call(ctx, "POST", route53API+z.id+"/rrset", nil, map[string]string{"Content-Type": "text/xml"}, append([]byte(xml.Header), body...))
	if err != nil {
		return err
	}
	if res.status == 200 {
		return nil
	}
	if res.status == 400 && awsError(res) == "InvalidChangeBatch" {
		return ErrPrerequisite
	}
	return r.problem(res)
}

func route53Action(action string, s ddi.Record) route53Change {
	c := route53Change{Action: action}
	c.Set.Name, c.Set.Type, c.Set.TTL = s.Name, s.Type, s.TTL
	for _, v := range s.Values {
		c.Set.Values = append(c.Set.Values, route53Value{v})
	}
	return c
}
func (r route53) create(ctx context.Context, z cloudZone, s ddi.Record) error {
	return r.change(ctx, z, route53Action("CREATE", s))
}
func (r route53) replace(ctx context.Context, z cloudZone, before, after ddi.Record) error {
	var add []ddi.Record
	if len(after.Values) > 0 {
		add = append(add, after)
	}
	return r.swap(ctx, z, []ddi.Record{before}, add)
}
func (r route53) swap(ctx context.Context, z cloudZone, remove, add []ddi.Record) error {
	return exactly(ctx, r, z, remove, add, func(remove, add []ddi.Record) error {
		var actions []route53Change
		for _, x := range remove {
			actions = append(actions, route53Action("DELETE", x))
		}
		for _, x := range add {
			actions = append(actions, route53Action("CREATE", x))
		}
		return r.change(ctx, z, actions...)
	})
}
