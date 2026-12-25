// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Move describes the provider that will serve the zones of a site next. Until
// the site itself is configured for it, zonectl only compares and copies.
type Move struct {
	BIND         *BIND  `json:",omitempty"`
	Cloud        *Cloud `json:",omitempty"`
	API, KeyFile string `json:",omitempty"`
	Authority    string
	// The write grant for the new provider. Without it the move is read-only.
	Update string `json:",omitempty"`
	// Zones are the further zones of the site that move as well.
	Zones         []MoreZone `json:",omitempty"`
	UpdateKeyFile string     `json:",omitempty"`
	Lock          string     `json:",omitempty"`
}

// Target returns the new provider as if the site already used it.
func (m Move) Target(site Config) (Config, error) {
	c := site
	c.BIND, c.Cloud, c.API, c.KeyFile, c.Authority = m.BIND, m.Cloud, m.API, m.KeyFile, m.Authority
	if c.Windows != nil {
		// The zones leave Windows. Its DHCP server may stay.
		w := *c.Windows
		if w.DNS = false; w.DHCP {
			c.Windows = &w
		} else {
			c.Windows = nil
		}
	}
	c.Secondary, c.Views, c.PeerSocket, c.NetBox, c.External, c.Zones = "", nil, "", nil, nil, m.Zones
	for _, z := range m.Zones {
		if site.more(z.Name) == nil {
			return c, errors.New("the new provider names the zone " + z.Name + ", which this site does not have")
		}
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	if m.Authority == site.Authority {
		return c, errors.New("the new provider needs its own authority address")
	}
	return c, nil
}

// Writer returns the new provider with its write grant.
func (m Move) Writer(site Config) (Config, error) {
	c, err := m.Target(site)
	if err != nil {
		return c, err
	}
	if m.Lock == "" {
		return c, errors.New("no write grant for the new provider")
	}
	return c.Writer(Grant{Scope: c.Scope, API: m.Update, Socket: c.Socket, Lock: m.Lock, Exclusive: true, UpdateKeyFile: m.UpdateKeyFile, zonesOnly: true})
}

func (m Move) Secrets() []string {
	c := Config{BIND: m.BIND, Cloud: m.Cloud, KeyFile: m.KeyFile}
	return append(c.Secrets(), m.UpdateKeyFile)
}

var plainTypes = []string{"A", "AAAA", "CAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT"}

// Writes tells whether this adapter can create a record set of a type.
func (c Config) Writes(typ string) bool {
	switch {
	case c.Cloud == nil:
		_, known := dns.StringToType[typ]
		return known
	case c.Cloud.Provider == "route53", c.Cloud.Provider == "google":
		return slices.Contains(plainTypes, typ)
	case c.Cloud.Provider == "azure":
		return typ == "A" || typ == "PTR"
	}
	return false // Cloudflare offers no safe condition.
}

// MoveBatch is how many sets one request creates. PowerDNS and BIND apply a
// request completely or not at all.
func (c Config) MoveBatch() int {
	if c.Cloud != nil {
		return 1
	}
	return 50
}

func (c Config) ownSets(list []ddi.MoveSet) error {
	for _, s := range list {
		if s.Zone != list[0].Zone || s.Zone == c.Policy || !c.holds(s.Zone) || !dns.IsSubDomain(s.Zone, s.Name) || len(s.Values) == 0 || !c.Writes(s.Type) {
			return errors.New("outside authorized zone or type")
		}
	}
	return nil
}

// ReadZones reads both zones of a site, and further ones by their name, in a form
// that two providers share.
func (c Config) ReadZones(ctx context.Context, more ...string) ([]ddi.Record, error) {
	var out []ddi.Record
	for _, zone := range append([]string{c.Scope.Zone, c.Scope.Reverse}, more...) {
		list, err := c.ReadZone(ctx, zone)
		if err != nil {
			return nil, errors.New(zone + " at " + c.DNSSystem() + ": " + err.Error())
		}
		for _, r := range list {
			r.Zone, r.Values = zone, shared(r)
			out = append(out, r)
		}
	}
	return out, nil
}

// plainRecord returns the value of a record without its name, lifetime and type.
func plainRecord(x dns.RR) string {
	if u, unknown := x.(*dns.RFC3597); unknown {
		return fmt.Sprintf(`\# %d %s`, len(u.Rdata)/2, strings.ToLower(u.Rdata))
	}
	return strings.TrimPrefix(x.String(), x.Header().String())
}

// shared writes each value the way this program's DNS library prints it, so a
// different spelling of the same value is no difference.
func shared(r ddi.Record) []string {
	out := slices.Clone(r.Values)
	for i, v := range out {
		if x, err := record(r.Name, r.TTL, r.Type, v); err == nil {
			out[i] = plainRecord(x)
		}
	}
	return ddi.MoveValues(r.Type, out)
}

func rrset(s ddi.MoveSet) ([]dns.RR, error) {
	var out []dns.RR
	for _, v := range s.Values {
		r, err := record(s.Name, s.TTL, s.Type, v)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Signed names the zones for which this provider has signing keys, and those for
// which it did not tell. Resolvers that validate accept no other provider for such
// a zone as long as its parent names these keys.
func (c Config) Signed(ctx context.Context, zones []string) (signed, unknown []string) {
	for _, zone := range zones {
		switch a := c.Reply(ctx, c.Servers(zone)[0].Address, zone, "DNSKEY"); {
		case a.Problem != "":
			unknown = append(unknown, zone)
		case len(a.Values) > 0:
			signed = append(signed, zone)
		}
	}
	return signed, unknown
}

// CreateSets adds record sets of one zone that do not exist yet.
func (c Config) CreateSets(ctx context.Context, list []ddi.MoveSet) error {
	if len(list) == 0 {
		return nil
	}
	if err := c.ownSets(list); err != nil {
		return err
	}
	zone := list[0].Zone
	if c.Cloud != nil {
		account, z, err := c.cloudZone(zone)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, cloudBudget)
		defer cancel()
		api, err := account.open(ctx, true)
		if err != nil {
			return err
		}
		for _, s := range list {
			if err = api.create(ctx, z, s.Record()); err != nil {
				return err
			}
		}
		return nil
	}
	if c.BIND != nil {
		m := new(dns.Msg).SetUpdate(zone)
		for _, s := range list {
			set, err := rrset(s)
			if err != nil {
				return err
			}
			if s.Type == "CNAME" {
				m.NameNotUsed(set[:1])
			} else {
				alias := &dns.ANY{Hdr: dns.RR_Header{Name: s.Name, Rrtype: dns.TypeCNAME}}
				m.RRsetNotUsed([]dns.RR{set[0], alias})
			}
			m.Insert(set)
		}
		err := c.BIND.send(ctx, m)
		var no Refusal
		if !errors.As(err, &no) {
			return err
		}
		if len(list) == 1 {
			return Refusal{[]string{list[0].Key()}, no.Reason}
		}
		// BIND stored nothing of the batch. Send its sets one by one to find the
		// ones it does not accept.
		for _, s := range list {
			var one Refusal
			switch err := c.CreateSets(ctx, []ddi.MoveSet{s}); {
			case errors.As(err, &one):
				no.Keys = append(no.Keys, one.Keys...)
			case err != nil:
				return err
			}
		}
		if len(no.Keys) == 0 {
			return nil
		}
		return no
	}
	// PowerDNS has no condition for this. Read again right before the write, and
	// rely on the exclusive grant for the moment in between.
	now, err := c.ReadZone(ctx, zone)
	if err != nil {
		return err
	}
	types := map[string][]string{}
	for _, r := range now {
		types[r.Name] = append(types[r.Name], r.Type)
	}
	sets := []any{}
	for _, s := range list {
		if have := types[s.Name]; slices.Contains(have, s.Type) || slices.Contains(have, "CNAME") || s.Type == "CNAME" && len(have) > 0 {
			return ErrPrerequisite
		}
		if _, err := rrset(s); err != nil {
			return err
		}
		records := []any{}
		for _, v := range s.Values {
			records = append(records, map[string]any{"content": v, "disabled": false})
		}
		sets = append(sets, map[string]any{"name": s.Name, "type": s.Type, "ttl": s.TTL, "changetype": "REPLACE", "records": records})
	}
	body, err := json.Marshal(map[string]any{"rrsets": sets})
	if err != nil {
		return err
	}
	_, err = c.power(ctx, http.MethodPatch, zone, body)
	return err
}

// RemoveSets removes record sets of one zone that are exactly as given.
func (c Config) RemoveSets(ctx context.Context, list []ddi.MoveSet) error {
	if len(list) == 0 {
		return nil
	}
	if err := c.ownSets(list); err != nil {
		return err
	}
	zone := list[0].Zone
	if c.Cloud != nil {
		account, z, err := c.cloudZone(zone)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, cloudBudget)
		defer cancel()
		api, err := account.open(ctx, true)
		if err != nil {
			return err
		}
		for _, s := range list {
			after := s.Record()
			after.Values = nil
			if err = api.replace(ctx, z, s.Record(), after); err != nil {
				return err
			}
		}
		return nil
	}
	if c.BIND != nil {
		m := new(dns.Msg).SetUpdate(zone)
		for _, s := range list {
			set, err := rrset(s)
			if err != nil {
				return err
			}
			m.Used(set)
			m.RemoveRRset(set[:1])
		}
		return c.BIND.send(ctx, m)
	}
	now, err := c.ReadZone(ctx, zone)
	if err != nil {
		return err
	}
	sets := []any{}
	for _, s := range list {
		if !slices.ContainsFunc(now, func(r ddi.Record) bool {
			return r.Name == s.Name && r.Type == s.Type && r.TTL == s.TTL && len(r.Disabled) == 0 && slices.Equal(shared(r), s.Values)
		}) {
			return ErrPrerequisite
		}
		sets = append(sets, map[string]any{"name": s.Name, "type": s.Type, "changetype": "DELETE"})
	}
	body, err := json.Marshal(map[string]any{"rrsets": sets})
	if err != nil {
		return err
	}
	_, err = c.power(ctx, http.MethodPatch, zone, body)
	return err
}

// Answers asks this site's authority for record sets and returns those that it
// answers differently, up to the limit.
func (c Config) Answers(ctx context.Context, list []ddi.MoveSet, limit int) ([]string, error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var mu sync.Mutex
	var wrong []string
	var failed error
	slots := make(chan struct{}, 16)
	var wait sync.WaitGroup
	for _, s := range list {
		slots <- struct{}{}
		if ctx.Err() != nil {
			<-slots
			break
		}
		wait.Go(func() {
			defer func() { <-slots }()
			ok, err := c.answers(ctx, s)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && failed == nil && ctx.Err() == nil {
				failed = errors.New("the authority " + c.Servers(s.Zone)[0].Address + " gave no usable answer for " + s.Name + ". " + err.Error())
				stop()
			}
			if err == nil && !ok && len(wrong) < limit {
				wrong = append(wrong, s.Name+" "+s.Type)
			}
		})
	}
	wait.Wait()
	slices.Sort(wrong)
	if failed == nil && ctx.Err() != nil {
		failed = errors.New("the authority " + c.Authority + " did not answer for every name in time")
	}
	return wrong, failed
}

func (c Config) answers(ctx context.Context, s ddi.MoveSet) (bool, error) {
	r, err := askDirect(ctx, c.Servers(s.Zone)[0].Address, s.Name, dns.StringToType[s.Type])
	if err != nil {
		return false, err
	}
	// Below a delegation the server refers to others instead of answering. Only
	// address records matter there, and they come as additional data.
	for _, x := range r.Ns {
		if h := x.Header(); h.Rrtype == dns.TypeNS && len(r.Answer) == 0 && !strings.EqualFold(h.Name, s.Name) && !strings.EqualFold(h.Name, s.Zone) && dns.IsSubDomain(h.Name, s.Name) {
			glue := map[string][]string{}
			addresses(r.Extra, glue, func(host string) bool { return host == s.Name })
			return len(glue[s.Name]) == 0 || s.Type != "A" && s.Type != "AAAA" || !slices.ContainsFunc(s.Values, func(v string) bool { return !slices.Contains(glue[s.Name], v) }), nil
		}
	}
	got := ddi.Record{Name: s.Name, Type: s.Type}
	// A delegation is a referral, so its records come beside the answer.
	for _, x := range append(slices.Clone(r.Answer), r.Ns...) {
		h := x.Header()
		if strings.EqualFold(h.Name, s.Name) && dns.TypeToString[h.Rrtype] == s.Type {
			got.TTL = h.Ttl
			got.Values = append(got.Values, strings.TrimPrefix(x.String(), h.String()))
		}
	}
	return got.TTL == s.TTL && slices.Equal(shared(got), s.Values), nil
}
