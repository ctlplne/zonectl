// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// ResolverAPI is the local API of a PowerDNS Recursor.
type ResolverAPI struct {
	API, KeyFile string
	// Forwarding lets zonectl change which servers the resolver asks for a zone.
	// The Recursor then needs the lines forward-zones= and forward-zones-recurse=.
	Forwarding bool `json:",omitempty"`
}

func (r ResolverAPI) validate() error {
	if a, e := netip.ParseAddrPort(r.API); e != nil || a.Port() == 0 || !a.Addr().IsLoopback() || a.Addr().Zone() != "" || !strings.HasPrefix(r.KeyFile, "/") {
		return errors.New("Access needs the loopback API of a PowerDNS Recursor and an absolute key file")
	}
	return nil
}

func (r ResolverAPI) call(ctx context.Context, method, path string, body, out any) error {
	key, err := secret.Read(r.KeyFile)
	if err != nil || len(bytes.TrimSpace(key)) == 0 {
		return secret.Reason(err, "missing API key")
	}
	var raw []byte
	if body != nil {
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+r.API+"/api/v1/servers/localhost"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", strings.TrimSpace(string(key)))
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: maxReplyTime, Transport: &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 5 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("PowerDNS Recursor unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity {
		var why struct{ Error string }
		json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&why)
		return Refusal{Reason: "PowerDNS Recursor answered: " + shorten(why.Error)}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("PowerDNS Recursor HTTP %d", resp.StatusCode)
	}
	if out != nil && json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out) != nil {
		return errors.New("unexpected PowerDNS Recursor reply")
	}
	return nil
}

type resolverSetting struct {
	Name  string   `json:"name"`
	Type  string   `json:"type"`
	Value []string `json:"value"`
}

const allowFrom = "/config/allow-from"

func (r ResolverAPI) read(ctx context.Context) (ddi.Record, error) {
	var out resolverSetting
	if err := r.call(ctx, http.MethodGet, allowFrom, nil, &out); err != nil {
		return ddi.Record{}, err
	}
	if out.Name != "allow-from" || len(out.Value) == 0 {
		return ddi.Record{}, errors.New("unexpected PowerDNS Recursor reply")
	}
	slices.Sort(out.Value)
	return ddi.Record{Zone: ddi.AccessName, Name: ddi.AccessName, Type: ddi.AccessType, Values: out.Value}, nil
}

// Allowed lists the networks that the resolver answers, if the site may read
// that.
func (c Config) Allowed(ctx context.Context) ([]string, error) {
	if c.Access == nil {
		return nil, nil
	}
	r, err := c.Access.read(ctx)
	return r.Values, err
}

// listens lists the addresses at which the resolver answers itself. A forwarding to
// one of them would let it ask itself.
func (c Config) listens(ctx context.Context) []string {
	out := []string{c.Resolver}
	port := "53"
	if at, err := netip.ParseAddrPort(c.Resolver); err == nil {
		port = strconv.Itoa(int(at.Port()))
	}
	add := func(ip netip.Addr, port string) {
		if text := net.JoinHostPort(ip.Unmap().String(), port); !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	inside := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}
	var all []struct {
		Name  string
		Value any
	}
	if err := c.Access.call(ctx, http.MethodGet, "/config", nil, &all); err != nil {
		for _, ip := range inside {
			add(ip, port)
		}
		return out
	}
	value := func(name string) string {
		for _, x := range all {
			if text, ok := x.Value.(string); ok && x.Name == name {
				return text
			}
		}
		return ""
	}
	if n := strings.TrimSpace(value("local-port")); n != "" {
		port = n
	}
	for _, text := range strings.FieldsFunc(value("local-address"), func(r rune) bool { return r == ',' || r == ' ' }) {
		ip, at := netip.Addr{}, port
		if both, err := netip.ParseAddrPort(text); err == nil {
			ip, at = both.Addr(), strconv.Itoa(int(both.Port()))
		} else if ip, err = netip.ParseAddr(strings.Trim(text, "[]")); err != nil {
			continue
		}
		if !ip.IsUnspecified() {
			add(ip, at)
			continue
		}
		// It answers at every address of its machine. Of those only these are known, as
		// other servers of the site can run on other machines.
		for _, own := range inside {
			add(own, at)
		}
		if own, err := netip.ParseAddrPort(c.Resolver); err == nil {
			add(own.Addr(), at)
		}
	}
	return out
}

// change replaces the whole list. The API has no condition, so read it again
// right before and rely on the exclusive grant for the moment in between.
func (r ResolverAPI) change(ctx context.Context, c ddi.SetChange) error {
	now, err := r.read(ctx)
	if err != nil {
		return err
	}
	if left, err := ddi.Remaining([]ddi.SetChange{c}, []ddi.Record{now}); err != nil || len(left) != 1 || c.After == nil {
		return ErrPrerequisite
	}
	var out resolverSetting
	return r.call(ctx, http.MethodPut, allowFrom, resolverSetting{"allow-from", "ConfigSetting", c.After.Values}, &out)
}

func (r ResolverAPI) seen(ctx context.Context, c ddi.SetChange) SetAnswer {
	out := SetAnswer{Name: c.Name, Type: c.Type, Values: []string{}}
	now, err := r.read(ctx)
	if err != nil {
		out.Problem = err.Error()
		return out
	}
	out.Values, out.State = now.Values, "other"
	if left, err := ddi.Remaining([]ddi.SetChange{c}, []ddi.Record{now}); err == nil {
		out.State = map[int]string{0: "new", 1: "old"}[len(left)]
	}
	return out
}

// policyLoaded tells when the resolver loaded the version of the policy zone that
// the DNS server has now. It is zero if the resolver has another version.
func (r ResolverAPI) policyLoaded(ctx context.Context, zone string, serial uint32) (time.Time, error) {
	var list map[string]struct {
		Serial  uint32
		Updated int64 `json:"last_update"`
	}
	if err := r.call(ctx, http.MethodGet, "/rpzstatistics", nil, &list); err != nil {
		return time.Time{}, err
	}
	for name, x := range list {
		if ddi.CanonicalName(name) == zone && x.Serial == serial && x.Updated > 0 {
			return time.Unix(x.Updated, 0), nil
		}
	}
	return time.Time{}, nil
}

// PolicyLoaded tells since when the resolver works with the present policy. ok
// is false if it cannot tell.
func (c Config) PolicyLoaded(ctx context.Context) (since time.Time, ok bool) {
	if c.Access == nil || c.Policy == "" {
		return time.Time{}, false
	}
	rules, err := c.ReadZone(ctx, c.Policy)
	if err != nil {
		return time.Time{}, false
	}
	for _, r := range rules {
		if f := strings.Fields(strings.Join(r.Values, " ")); r.Type == "SOA" && r.Name == c.Policy && len(f) == 7 {
			n, err := strconv.ParseUint(f[2], 10, 32)
			if err != nil {
				return time.Time{}, false
			}
			since, err = c.Access.policyLoaded(ctx, c.Policy, uint32(n))
			return since, err == nil
		}
	}
	return time.Time{}, false
}

// stores asks a server of the policy zone for the records of a rule.
func (c Config) stores(ctx context.Context, s ddi.SetChange, server string) SetAnswer {
	out := SetAnswer{Name: s.Name, Type: s.Type, Values: []string{}, State: "new"}
	for _, x := range ddi.PolicyRecords(s) {
		a := c.seen(ctx, x, server)
		if a.Problem != "" || a.State != "new" {
			a.Name, a.Type = s.Name, s.Type
			return a
		}
		out.TTL = max(out.TTL, a.TTL)
		out.Values = append(out.Values, a.Values...)
	}
	return out
}

// obeys asks the resolver for the name that a rule is about, and compares what
// a client gets with what decides about the name before and after the change.
// The change comes from ddi.RecordRules.Decide. Without a side, clients get the
// real answer, which zonectl does not know.
func (c Config) obeys(ctx context.Context, s ddi.SetChange) SetAnswer {
	out := SetAnswer{Name: s.Name, Type: s.Type, Values: []string{}}
	name := strings.Replace(ddi.Trigger(s.Zone, s.Name), "*.", ddi.AnyLabel, 1)
	rule := func(x *ddi.SetState) string {
		if x == nil || len(x.Values) == 0 {
			return ""
		}
		return x.Values[0]
	}
	want, had := rule(s.After), rule(s.Before)
	typ := dns.TypeA
	for _, v := range []string{had, want} {
		if to, ok := strings.CutPrefix(v, "redirect "); ok {
			if ip, err := netip.ParseAddr(to); err == nil && ip.Is6() {
				typ = dns.TypeAAAA
			}
		}
	}
	m := new(dns.Msg).SetQuestion(name, typ)
	r, err := exchange(ctx, dns.Client{Timeout: 2 * time.Second}, m, c.Resolver)
	if err != nil {
		// A dropped question looks like this, and so does a silent resolver.
		if _, again := exchange(ctx, dns.Client{Timeout: 2 * time.Second}, m, c.Resolver); want == "drop" && again != nil && c.awake(ctx) {
			out.State = "new"
			return out
		}
		out.Problem = "no usable answer"
		return out
	}
	for _, x := range r.Answer {
		h := x.Header()
		out.TTL = max(out.TTL, h.Ttl)
		if h.Rrtype == typ || h.Rrtype == dns.TypeCNAME {
			out.Values = append(out.Values, strings.TrimPrefix(x.String(), h.String()))
		}
	}
	follows := func(values []string) bool {
		if values[0] == "tcp" {
			return r.Truncated
		}
		return ddi.Obeys(values, dns.RcodeToString[r.Rcode], out.Values)
	}
	switch {
	case want != "":
		out.State = "old"
		if follows(s.After.Values) {
			out.State = "new"
		}
	case had == "" || !follows(s.Before.Values):
		out.State = "new"
	case had == "block" || had == "empty":
		out.State = "unclear" // The real answer can be the same.
	default:
		out.State = "old"
	}
	return out
}

// Reply asks one server one question, the way a client asks the resolver.
func (c Config) Reply(ctx context.Context, server, name, typ string) ddi.Reply {
	out := ddi.Reply{Values: []string{}}
	code := dns.StringToType[typ]
	r, err := c.askSet(ctx, server, name, code)
	if err != nil {
		out.Problem = ddi.Sentence(err.Error())
		if c.recurses(server) && strings.Contains(err.Error(), "SERVFAIL") {
			// The same question without checks tells whether signatures are the reason.
			m := new(dns.Msg).SetQuestion(name, code)
			m.CheckingDisabled = true
			if x, e := exchange(ctx, dns.Client{Timeout: 2 * time.Second}, m, server); e == nil && (x.Rcode == dns.RcodeSuccess || x.Rcode == dns.RcodeNameError) {
				out.Validation = ddi.Bogus
			}
		}
		return out
	}
	out.Status = dns.RcodeToString[r.Rcode]
	got := ddi.Record{Name: name, Type: typ}
	for _, x := range r.Answer {
		h := x.Header()
		if out.TTL == 0 || h.Ttl < out.TTL {
			out.TTL = h.Ttl
		}
		switch a, alias := x.(*dns.CNAME); {
		case h.Rrtype == code:
			got.Values = append(got.Values, strings.TrimPrefix(x.String(), h.String()))
		case alias && ddi.CanonicalName(h.Name) == ddi.CanonicalName(name):
			out.Alias = ddi.CanonicalName(a.Target)
		}
	}
	out.Values = append(out.Values, ddi.SameSpelling([]ddi.Record{got})[0].Values...)
	if len(r.Answer) == 0 {
		if ttl := negativeTTL(name, r); ttl != nil {
			out.TTL = *ttl
		}
	}
	if c.recurses(server) {
		m := new(dns.Msg).SetQuestion(name, code)
		m.SetEdns0(1232, true)
		if x, e := exchange(ctx, dns.Client{Timeout: 2 * time.Second}, m, server); e == nil && x.AuthenticatedData {
			out.Validation = ddi.Secure
		}
	}
	return out
}

func (c Config) awake(ctx context.Context) bool {
	_, err := c.askSet(ctx, c.Resolver, c.Scope.Zone, dns.TypeSOA)
	return err == nil
}
