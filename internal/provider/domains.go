// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// DomainWatch names the exact servers that may be asked about one registered
// domain. Nameservers found in answers are compared but never contacted.
type DomainWatch struct {
	Name             string
	Parents, Servers []string
	RDAP             string `json:",omitempty"`
	RDAPCAFile       string `json:",omitempty"`
	// Validator is a resolver that validates answers for this domain.
	Validator string `json:",omitempty"`
}

func ValidateDomains(list []DomainWatch) error {
	seen := map[string]bool{}
	if len(list) > ddi.MaxDomains {
		return fmt.Errorf("one site can watch up to %d domains", ddi.MaxDomains)
	}
	for _, w := range list {
		name, err := ddi.Host(w.Name)
		if err != nil || name != w.Name || seen[name] || !strings.Contains(strings.TrimSuffix(name, "."), ".") {
			return errors.New("each watched domain needs one canonical name such as example.com.")
		}
		seen[name] = true
		if len(w.Parents) == 0 || len(w.Parents) > 8 || len(w.Servers) == 0 || len(w.Servers) > 13 || endpoints(w.Parents...) != nil || endpoints(w.Servers...) != nil {
			return errors.New(w.Name + " needs 1 to 8 parent servers and 1 to 13 of its own servers as distinct address:port values")
		}
		if w.Validator != "" && endpoints(w.Validator) != nil {
			return errors.New(w.Name + " needs its validating resolver as address:port")
		}
		if w.RDAP != "" && !RestrictedURL(w.RDAP) || w.RDAPCAFile != "" && (w.RDAP == "" || !strings.HasPrefix(w.RDAPCAFile, "/")) {
			return errors.New(w.Name + " needs an https RDAP address and an absolute certificate path")
		}
	}
	return nil
}

// askDirect sends one non-recursive question and accepts only its own answer.
func askDirect(ctx context.Context, server, name string, typ uint16) (*dns.Msg, error) {
	m := new(dns.Msg).SetQuestion(name, typ)
	m.RecursionDesired = false
	m.SetEdns0(1232, true)
	client := dns.Client{Timeout: 2 * time.Second}
	r, err := exchange(ctx, client, m, server)
	if err == nil && r.Truncated {
		client.Net = "tcp"
		r, err = exchange(ctx, client, m, server)
	}
	if err != nil {
		return nil, errors.New("No answer.")
	}
	if r.Id != m.Id || !r.Response || r.Truncated || len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Name, name) || r.Question[0].Qtype != typ {
		return nil, errors.New("Invalid answer.")
	}
	if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		return nil, errors.New("It answered " + dns.RcodeToString[r.Rcode] + ".")
	}
	return r, nil
}

func nsNames(list []dns.RR, name string) []string {
	out := []string{}
	for _, rr := range list {
		if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(ns.Hdr.Name, name) {
			out = append(out, strings.ToLower(ns.Ns))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func addresses(list []dns.RR, into map[string][]string, wanted func(string) bool) {
	for _, rr := range list {
		host, ip := strings.ToLower(rr.Header().Name), ""
		switch a := rr.(type) {
		case *dns.A:
			ip = a.A.String()
		case *dns.AAAA:
			ip = a.AAAA.String()
		}
		if ip != "" && wanted(host) && !slices.Contains(into[host], ip) {
			into[host] = append(into[host], ip)
			slices.Sort(into[host])
		}
	}
}

func dsText(d *dns.DS) string {
	return fmt.Sprintf("%d %d %d %s", d.KeyTag, d.Algorithm, d.DigestType, strings.ToUpper(d.Digest))
}

func readParent(ctx context.Context, server, name string) (ddi.ParentView, []*dns.DS) {
	out := ddi.ParentView{Server: server, Nameservers: []string{}, Glue: map[string][]string{}, DS: []string{}}
	r, err := askDirect(ctx, server, name, dns.TypeNS)
	if err != nil {
		out.Problem = err.Error()
		return out, nil
	}
	// A parent refers to the domain. If it also serves the domain, it answers.
	out.Nameservers = nsNames(append(slices.Clone(r.Answer), r.Ns...), name)
	if len(out.Nameservers) == 0 {
		if !r.Authoritative {
			out.Problem = "It is not responsible for the parent zone."
		}
		return out, nil
	}
	out.Delegated = true
	addresses(r.Extra, out.Glue, func(h string) bool { return slices.Contains(out.Nameservers, h) })
	r, err = askDirect(ctx, server, name, dns.TypeDS)
	if err != nil || !r.Authoritative {
		out.Problem = "It gave no usable answer about DS records."
		return out, nil
	}
	var list []*dns.DS
	for _, rr := range r.Answer {
		if d, ok := rr.(*dns.DS); ok && strings.EqualFold(d.Hdr.Name, name) {
			list = append(list, d)
			out.DS, out.DSTTL = append(out.DS, dsText(d)), d.Hdr.Ttl
		}
	}
	slices.Sort(out.DS)
	return out, list
}

func readServer(ctx context.Context, server, name string, parent []*dns.DS, now time.Time) ddi.ServerView {
	out := ddi.ServerView{Server: server, Nameservers: []string{}, Addresses: map[string][]string{}, Matched: []string{}, Linked: []string{}, Published: []string{}, Signing: []string{}, Data: []string{}, Wanted: []string{}}
	fail := func(why string) ddi.ServerView { out.Problem = why; return out }
	r, err := askDirect(ctx, server, name, dns.TypeSOA)
	if err != nil {
		return fail(err.Error())
	}
	var data []dns.RR
	var dataSignatures []*dns.RRSIG
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.SOA:
			if strings.EqualFold(x.Hdr.Name, name) {
				out.Serial, data = x.Serial, []dns.RR{x}
			}
		case *dns.RRSIG:
			if x.TypeCovered == dns.TypeSOA && strings.EqualFold(x.SignerName, name) {
				dataSignatures = append(dataSignatures, x)
			}
		}
	}
	if data == nil || !r.Authoritative {
		return fail("It is not authoritative for it.")
	}
	if r, err = askDirect(ctx, server, name, dns.TypeNS); err != nil || !r.Authoritative {
		return fail("It gave no usable answer about NS records.")
	}
	if out.Nameservers = nsNames(r.Answer, name); len(out.Nameservers) == 0 {
		return fail("It publishes no NS records for it.")
	}
	for _, host := range out.Nameservers[:min(len(out.Nameservers), 13)] {
		if host != name && !strings.HasSuffix(host, "."+name) {
			continue
		}
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if r, err = askDirect(ctx, server, host, typ); err != nil {
				return fail("It gave no usable answer about " + host)
			}
			addresses(r.Answer, out.Addresses, func(h string) bool { return h == host })
		}
	}
	if r, err = askDirect(ctx, server, name, dns.TypeDNSKEY); err != nil || !r.Authoritative {
		return fail("It gave no usable answer about signing keys.")
	}
	var set []dns.RR
	var signatures []*dns.RRSIG
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.DNSKEY:
			if strings.EqualFold(x.Hdr.Name, name) {
				set, out.KeyTTL = append(set, x), x.Hdr.Ttl
			}
		case *dns.RRSIG:
			if x.TypeCovered == dns.TypeDNSKEY && strings.EqualFold(x.SignerName, name) {
				signatures = append(signatures, x)
			}
		}
	}
	out.Keys = len(set)
	signs := func(key *dns.DNSKEY, over []dns.RR, by []*dns.RRSIG) bool {
		return slices.ContainsFunc(by, func(s *dns.RRSIG) bool {
			return s.KeyTag == key.KeyTag() && s.ValidityPeriod(now) && s.Verify(key, over) == nil
		})
	}
	for _, rr := range set {
		key := rr.(*dns.DNSKEY)
		ds := key.ToDS(dns.SHA256)
		if ds == nil {
			continue
		}
		text := dsText(ds)
		out.Published = append(out.Published, text)
		if signs(key, set, signatures) {
			out.Signing = append(out.Signing, text)
		}
		if signs(key, data, dataSignatures) {
			out.Data = append(out.Data, text)
		}
	}
	if len(set) > 0 {
		// The zone can ask its parent for other DS records, RFC 7344.
		if r, err = askDirect(ctx, server, name, dns.TypeCDS); err == nil && r.Authoritative {
			for _, rr := range r.Answer {
				if d, ok := rr.(*dns.CDS); ok && strings.EqualFold(d.Hdr.Name, name) {
					out.Wanted = append(out.Wanted, dsText(&d.DS))
				}
			}
			slices.Sort(out.Wanted)
		}
	}
	for _, d := range parent {
		for _, rr := range set {
			key := rr.(*dns.DNSKEY)
			if key.KeyTag() != d.KeyTag || key.Algorithm != d.Algorithm || key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 {
				continue
			}
			if ref := key.ToDS(d.DigestType); ref == nil || !strings.EqualFold(ref.Digest, d.Digest) {
				continue
			}
			text := dsText(d)
			if !slices.Contains(out.Matched, text) {
				out.Matched = append(out.Matched, text)
			}
			for _, sig := range signatures {
				if sig.KeyTag != d.KeyTag || !sig.ValidityPeriod(now) || sig.Verify(key, set) != nil {
					continue
				}
				if !slices.Contains(out.Linked, text) {
					out.Linked = append(out.Linked, text)
				}
				// The latest usable signature decides how long validation works.
				if end := time.Unix(int64(sig.Expiration), 0).UTC(); out.SignedUntil == nil || end.After(*out.SignedUntil) {
					out.SignedUntil = &end
				}
			}
		}
	}
	return out
}

// readRegistry reads public registration data over RDAP, RFC 9083. It ignores
// contact details.
func (c Config) readRegistry(ctx context.Context, w DomainWatch) *ddi.RegistryView {
	out := &ddi.RegistryView{Source: c.source("RDAP"), Nameservers: []string{}, Status: []string{}}
	client, err := RestrictedClient(w.RDAPCAFile)
	if err != nil {
		out.Source.Problem = "The certificate authority file cannot be read."
		return out
	}
	r := &remote{name: "RDAP", base: strings.TrimSuffix(w.RDAP, "/"), client: client, sign: func(*http.Request, []byte) error { return nil }}
	res, err := r.call(ctx, "GET", "/domain/"+url.PathEscape(strings.TrimSuffix(w.Name, ".")), nil, map[string]string{"Accept": "application/rdap+json"}, nil)
	if err != nil || res.status != 200 {
		out.Source.Problem = "The registry gave no usable answer."
		return out
	}
	var body struct {
		LDHName  string `json:"ldhName"`
		Status   []string
		Events   []struct{ EventAction, EventDate string }
		Entities []struct {
			Roles      []string
			VCardArray []json.RawMessage
		}
		Nameservers []struct {
			LDHName string `json:"ldhName"`
		}
	}
	if json.Unmarshal(res.body, &body) != nil || !strings.EqualFold(strings.TrimSuffix(body.LDHName, "."), strings.TrimSuffix(w.Name, ".")) {
		out.Source.Problem = "The registry answered for something else."
		return out
	}
	for _, e := range body.Events {
		if strings.EqualFold(e.EventAction, "expiration") {
			if at, err := time.Parse(time.RFC3339, e.EventDate); err == nil {
				out.Expires = at.UTC().Format(time.DateOnly)
			}
		}
	}
	if out.Expires == "" {
		out.Source.Problem = "The registry record has no expiry date."
	}
	out.Status = append(out.Status, body.Status...)
	for _, n := range body.Nameservers {
		if host, err := ddi.Host(n.LDHName); err == nil {
			out.Nameservers = append(out.Nameservers, host)
		}
	}
	slices.Sort(out.Nameservers)
	for _, e := range body.Entities {
		if !slices.Contains(e.Roles, "registrar") || len(e.VCardArray) != 2 {
			continue
		}
		var card [][]any
		json.Unmarshal(e.VCardArray[1], &card)
		for _, line := range card {
			if len(line) == 4 && line[0] == "fn" {
				out.Registrar, _ = line[3].(string)
			}
		}
	}
	return out
}

// CheckDomains looks at every watched domain. Slow servers delay only their own
// domain, and the caller's deadline ends all of them.
func (c Config) CheckDomains(ctx context.Context, list []DomainWatch) []ddi.DomainCheck {
	out := make([]ddi.DomainCheck, len(list))
	slots := make(chan struct{}, 8)
	var wait sync.WaitGroup
	for i, w := range list {
		wait.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			x := ddi.DomainCheck{Name: w.Name, Source: c.source("Delegation"), Parents: []ddi.ParentView{}, Servers: make([]ddi.ServerView, len(w.Servers))}
			var known []*dns.DS
			for _, p := range w.Parents {
				view, ds := readParent(ctx, p, w.Name)
				x.Parents = append(x.Parents, view)
				for _, d := range ds {
					if !slices.ContainsFunc(known, func(k *dns.DS) bool { return dsText(k) == dsText(d) }) {
						known = append(known, d)
					}
				}
			}
			var servers sync.WaitGroup
			for j, s := range w.Servers {
				servers.Go(func() { x.Servers[j] = readServer(ctx, s, w.Name, known, time.Now()) })
			}
			if w.RDAP != "" {
				x.Registry = c.readRegistry(ctx, w)
			}
			if w.Validator != "" {
				x.Validation = validates(ctx, w.Validator, w.Name)
			}
			servers.Wait()
			out[i] = x
		})
	}
	wait.Wait()
	return out
}
