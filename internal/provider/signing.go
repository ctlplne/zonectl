// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// zonectl asks PowerDNS to make, list and remove signing keys. It never asks
// for a private key and drops the one that PowerDNS returns with a new key.

// WritesKeys tells whether a grant lets zonectl change the keys of this site.
func (c Config) WritesKeys(g Grant) bool {
	return g.Keys && c.BIND == nil && c.Cloud == nil && (c.Windows == nil || !c.Windows.DNS)
}

// Keys lists the signing keys of one zone.
func (c Config) Keys(ctx context.Context, zone string) ([]ddi.SigningKey, error) {
	raw, err := c.powerAt(ctx, http.MethodGet, zone, "/cryptokeys", nil)
	if err != nil {
		return nil, err
	}
	var list []struct {
		ID                int
		KeyType, DNSKey   string
		Active, Published *bool
	}
	if json.Unmarshal(raw, &list) != nil {
		return nil, errors.New("unexpected PowerDNS reply about keys")
	}
	out := []ddi.SigningKey{}
	for _, k := range list {
		rr, err := dns.NewRR(zone + " 60 IN DNSKEY " + k.DNSKey)
		key, ok := rr.(*dns.DNSKEY)
		if err != nil || !ok || k.Active == nil || k.Published == nil {
			return nil, errors.New("unexpected PowerDNS reply about keys")
		}
		ds := key.ToDS(dns.SHA256)
		if ds == nil {
			return nil, errors.New("unexpected PowerDNS reply about keys")
		}
		digests := []string{}
		for _, kind := range []uint8{dns.SHA1, dns.SHA256, dns.SHA384} {
			if d := key.ToDS(kind); d != nil {
				digests = append(digests, dsText(d))
			}
		}
		out = append(out, ddi.SigningKey{Digests: digests, ID: strconv.Itoa(k.ID), Role: strings.ToLower(k.KeyType), Algorithm: key.Algorithm, Active: *k.Active, Published: *k.Published, DS: dsText(ds)})
	}
	slices.SortFunc(out, func(a, b ddi.SigningKey) int { return cmp.Compare(a.DS, b.DS) })
	return out, nil
}

// AddKey makes one key that signs everything, and publishes it at once.
func (c Config) AddKey(ctx context.Context, zone string, algorithm uint8) error {
	body := map[string]any{"keytype": "csk", "active": true, "published": true, "algorithm": algorithm}
	if algorithm == dns.RSASHA256 || algorithm == dns.RSASHA512 {
		body["bits"] = 2048
	}
	raw, err := json.Marshal(body)
	if err == nil {
		_, err = c.powerAt(ctx, http.MethodPost, zone, "/cryptokeys", raw)
	}
	return err
}

// RemoveKey removes one key. A key that is gone already is no error.
func (c Config) RemoveKey(ctx context.Context, zone, id string) error {
	if _, err := strconv.Atoi(id); err != nil {
		return errors.New("invalid key number")
	}
	_, err := c.powerAt(ctx, http.MethodDelete, zone, "/cryptokeys/"+id, nil)
	if gone := (Refusal{}); errors.As(err, &gone) {
		if list, e := c.Keys(ctx, zone); e == nil && !slices.ContainsFunc(list, func(k ddi.SigningKey) bool { return k.ID == id }) {
			return nil
		}
	}
	return err
}

// Resigned prepares the proofs for missing names and raises the serial, so that
// other name servers copy the zone with its new signatures.
func (c Config) Resigned(ctx context.Context, zone string, signed bool) error {
	if signed {
		if _, err := c.powerAt(ctx, http.MethodPut, zone, "/rectify", nil); err != nil {
			return err
		}
	}
	records, err := c.ReadZone(ctx, zone)
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.Type != "SOA" || r.Name != zone || len(r.Values) != 1 {
			continue
		}
		f := strings.Fields(r.Values[0])
		if len(f) != 7 {
			break
		}
		n, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			break
		}
		f[2] = strconv.FormatUint(uint64(uint32(n+1)), 10)
		body, err := json.Marshal(map[string]any{"rrsets": []any{map[string]any{"name": zone, "type": "SOA", "ttl": r.TTL, "changetype": "REPLACE", "records": []any{map[string]any{"content": strings.Join(f, " "), "disabled": false}}}}})
		if err != nil {
			return err
		}
		_, err = c.powerAt(ctx, http.MethodPatch, zone, "", body)
		return err
	}
	return errors.New("the zone has no readable SOA record")
}

// validates asks a validating resolver for a name that nobody asked for before,
// so that an older answer cannot hide a new problem.
func validates(ctx context.Context, resolver, zone string) string {
	ask := func(name string, unchecked bool) *dns.Msg {
		m := new(dns.Msg).SetQuestion(name, dns.TypeSOA)
		m.SetEdns0(1232, true)
		m.CheckingDisabled = unchecked
		client := dns.Client{Timeout: 4 * time.Second}
		r, err := exchange(ctx, client, m, resolver)
		if err == nil && r.Truncated {
			client.Net = "tcp"
			r, err = exchange(ctx, client, m, resolver)
		}
		if err != nil || !r.Response || !r.RecursionAvailable || len(r.Question) != 1 || r.Question[0] != m.Question[0] {
			return nil
		}
		return r
	}
	fresh := "zonectl-" + strings.ToLower(rand.Text()[:12]) + "." + zone
	good := func(r *dns.Msg) bool {
		return r != nil && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError)
	}
	r := ask(fresh, false)
	switch {
	case r != nil && r.Rcode == dns.RcodeServerFailure && good(ask(fresh, true)):
		return ddi.Bogus
	case !good(r):
		return ""
	case r.AuthenticatedData:
		return ddi.Secure
	}
	// Some zones prove missing names without the secure mark.
	if r = ask(zone, false); good(r) && r.AuthenticatedData {
		return ddi.Secure
	}
	return ddi.Insecure
}

// Hosts finds addresses of name servers. It asks the site's resolver for those
// that the zones do not know.
func (c Config) Hosts(ctx context.Context, hosts []string, known map[string][]string) []string {
	var out []string
	for _, h := range hosts {
		list := known[h]
		for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if len(known[h]) > 0 {
				break
			}
			r, err := c.askSet(ctx, c.Resolver, h, typ)
			if err != nil {
				continue
			}
			found := map[string][]string{}
			addresses(r.Answer, found, func(string) bool { return true })
			for _, name := range slices.Sorted(maps.Keys(found)) {
				list = append(list, found[name]...)
			}
		}
		for _, ip := range list {
			out = append(out, net.JoinHostPort(ip, "53"))
		}
	}
	return out
}

// Resolves tells whether at least one DS record of a delegated zone fits a key
// that every one of the zone's servers publishes and signs with. A list that
// fits none makes the whole zone fail for everyone who validates.
func (c Config) Resolves(ctx context.Context, servers []string, zone string, list []string) (bool, error) {
	var want []*dns.DS
	for _, text := range list {
		tag, algorithm, digest, hash, ok := ddi.ReadDS(text)
		if !ok {
			return false, errors.New("unreadable DS record")
		}
		want = append(want, &dns.DS{KeyTag: tag, Algorithm: algorithm, DigestType: digest, Digest: hash})
	}
	last, answered := errors.New("no name server of "+zone+" is known"), false
	for _, s := range servers {
		view := readServer(ctx, s, zone, want, time.Now())
		if view.Problem != "" {
			last = errors.New("the name server " + s + " of " + zone + " gave no usable answer. " + view.Problem)
			continue
		}
		if answered = true; len(view.Linked) == 0 {
			return false, nil
		}
	}
	if answered {
		return true, nil
	}
	return false, last
}
