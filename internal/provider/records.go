// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Public tells whether everyone can ask for the names of this site. zonectl
// knows that only for zones at a cloud provider.
func (c Config) Public() bool { return c.Cloud != nil && !c.Cloud.Private }

// RecordZones reads the zones of this site in the spelling in which record
// changes are compared.
func (c Config) RecordZones(ctx context.Context) ([]ddi.Record, error) {
	list, err := c.ReadZones(ctx)
	if err == nil && c.Policy != "" {
		var rules []ddi.Record
		if rules, err = c.PolicyZone(ctx); err != nil {
			return nil, err
		}
		list = append(list, ddi.PolicyRules(c.Policy, rules)...)
	}
	return ddi.SameSpelling(list), err
}

// PolicyZone reads the zone with the rules about names of others as it stands at
// the DNS server.
func (c Config) PolicyZone(ctx context.Context) ([]ddi.Record, error) {
	rules, err := c.ReadZone(ctx, c.Policy)
	if err != nil {
		return nil, errors.New(c.Policy + " at " + c.DNSSystem() + ": " + err.Error())
	}
	for i := range rules {
		rules[i].Zone = c.Policy
	}
	return ddi.SameSpelling(rules), nil
}

// WritesRecord tells whether this adapter can store a type. PowerDNS and BIND
// also keep types that this program does not know.
func (c Config) WritesRecord(typ string) bool {
	switch typ {
	case ddi.PolicyType:
		return c.Policy != ""
	case ddi.AccessType:
		return c.Access != nil
	case ddi.ForwardType:
		return c.Access != nil && c.Access.Forwarding
	case ddi.DHCPType:
		return c.hasKea()
	}
	return c.Writes(typ) || c.Cloud == nil && strings.HasPrefix(typ, "TYPE")
}

// PlainNames tells whether the provider takes only letters, digits, hyphens,
// underscores and slashes in the name of a record. Of the supported ones, only
// BIND 9 takes any character.
func (c Config) PlainNames() bool { return c.BIND == nil }

func (c Config) ownChanges(list []ddi.SetChange) error {
	for _, s := range list {
		known := c.holds(s.Zone) && (s.Type == ddi.PolicyType) == (s.Zone == c.Policy && c.Policy != "") && dns.IsSubDomain(s.Zone, s.Name)
		switch s.Type {
		case ddi.AccessType, ddi.ForwardType:
			known = s.Zone == ddi.AccessName
		case ddi.DHCPType:
			known = s.Zone == ddi.DHCPZone && dns.IsSubDomain(s.Zone, s.Name)
		}
		if s.Zone != list[0].Zone || !known || !c.WritesRecord(s.Type) || s.Before == nil && s.After == nil {
			return errors.New("outside authorized zone or type")
		}
		if c.PlainNames() && strings.Contains(s.Name, `\`) {
			return Refusal{[]string{s.Label()}, "zonectl cannot write a name with spaces or special characters at " + c.DNSSystem()}
		}
	}
	return nil
}

func state(s ddi.SetChange, x *ddi.SetState) ddi.MoveSet {
	return ddi.MoveSet{Zone: s.Zone, Name: s.Name, Type: s.Type, TTL: x.TTL, Values: x.Values}
}

// ChangeSets takes record sets of one zone from one state to the other. It
// fails with ErrPrerequisite if the provider has any other state, and then
// nothing was written. PowerDNS, BIND 9, Route 53 and Google Cloud DNS carry out
// the whole list or nothing. Azure DNS takes one set after the other.
func (c Config) ChangeSets(ctx context.Context, list []ddi.SetChange) error {
	if len(list) == 0 {
		return nil
	}
	if err := c.ownChanges(list); err != nil {
		return err
	}
	zone := list[0].Zone
	switch list[0].Type {
	case ddi.AccessType, ddi.ForwardType:
		// The resolver takes one setting after the other.
		for _, s := range list {
			change := c.Access.changeForward
			if s.Type == ddi.AccessType {
				change = c.Access.change
			}
			if err := change(ctx, s); err != nil {
				return err
			}
		}
		return nil
	case ddi.DHCPType:
		return c.changeDHCP(ctx, list)
	case ddi.PolicyType:
		var sets []ddi.SetChange
		for _, s := range list {
			sets = append(sets, ddi.PolicyRecords(s)...)
		}
		list = sets
	}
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
		return api.apply(ctx, z, list)
	}
	if c.BIND != nil {
		return c.BIND.changeSets(ctx, zone, list)
	}
	// PowerDNS has no condition for this. Read again right before the write, and
	// rely on the exclusive grant for the moment in between.
	now, err := c.ReadZone(ctx, zone)
	if err != nil {
		return err
	}
	if left, err := ddi.Remaining(list, ddi.SameSpelling(now)); err != nil || len(left) != len(list) {
		return ErrPrerequisite
	}
	var gone, there []any
	for _, s := range list {
		if s.After == nil {
			gone = append(gone, map[string]any{"name": s.Name, "type": s.Type, "changetype": "DELETE"})
			continue
		}
		records := []any{}
		for _, v := range s.After.Values {
			records = append(records, map[string]any{"content": v, "disabled": false})
		}
		there = append(there, map[string]any{"name": s.Name, "type": s.Type, "ttl": s.After.TTL, "changetype": "REPLACE", "records": records})
	}
	// Removals come first, so that an address can take the place of an alias.
	body, err := json.Marshal(map[string]any{"rrsets": append(gone, there...)})
	if err != nil {
		return err
	}
	_, err = c.power(ctx, http.MethodPatch, zone, body)
	return err
}

// changeSets names the whole state before the change as a condition, so BIND
// refuses the update if anything differs.
func (b BIND) changeSets(ctx context.Context, zone string, list []ddi.SetChange) error {
	m := new(dns.Msg).SetUpdate(zone)
	var gone, there []dns.RR
	for _, s := range list {
		if s.Before == nil {
			one, err := rrset(state(s, s.After))
			if err != nil {
				return err
			}
			m.RRsetNotUsed(one[:1])
		} else {
			old, err := rrset(state(s, s.Before))
			if err != nil {
				return err
			}
			m.Used(old)
			gone = append(gone, old[0])
		}
		if s.After != nil {
			now, err := rrset(state(s, s.After))
			if err != nil {
				return err
			}
			there = append(there, now...)
		}
	}
	m.RemoveRRset(gone)
	m.Insert(there)
	return b.send(ctx, m)
}

// both lists the sets that a change removes and those that it adds.
func both(list []ddi.SetChange) (remove, add []ddi.Record) {
	for _, s := range list {
		if s.Before != nil {
			remove = append(remove, state(s, s.Before).Record())
		}
		if s.After != nil {
			add = append(add, state(s, s.After).Record())
		}
	}
	return remove, add
}

func (r route53) apply(ctx context.Context, z cloudZone, list []ddi.SetChange) error {
	remove, add := both(list)
	return r.swap(ctx, z, remove, add)
}

func (g google) apply(ctx context.Context, z cloudZone, list []ddi.SetChange) error {
	remove, add := both(list)
	return g.swap(ctx, z, remove, add)
}

func (a azure) apply(ctx context.Context, z cloudZone, list []ddi.SetChange) error {
	// Removals come first, as at the other providers.
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(x, y ddi.SetChange) int {
		switch {
		case x.After == nil && y.After != nil:
			return -1
		case x.After != nil && y.After == nil:
			return 1
		}
		return 0
	})
	for _, s := range list {
		var err error
		switch {
		case s.Before == nil:
			err = a.create(ctx, z, state(s, s.After).Record())
		case s.After == nil:
			gone := state(s, s.Before).Record()
			gone.Values = nil
			err = a.replace(ctx, z, state(s, s.Before).Record(), gone)
		default:
			err = a.replace(ctx, z, state(s, s.Before).Record(), state(s, s.After).Record())
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (cloudflare) apply(context.Context, cloudZone, []ddi.SetChange) error {
	return ErrCloudflareReadOnly
}

// SetAnswer tells how one server answers for a changed record set.
type SetAnswer struct {
	Name, Type string
	State      string // new, old, other, none or unclear
	Values     []string
	TTL        uint32 // how much longer a cache may keep this answer
	Problem    string `json:",omitempty"`
}

// Seen asks one server for every changed set. The site's resolver is asked like
// a client asks it, any other server for its own data.
func (c Config) Seen(ctx context.Context, list []ddi.SetChange, server string) []SetAnswer {
	out := make([]SetAnswer, len(list))
	slots := make(chan struct{}, lookups)
	dhcp := sync.OnceValues(func() ([]ddi.Record, error) {
		now, _, err := c.dhcpSettings(ctx)
		return now, err
	})
	var running sync.WaitGroup
	for i, s := range list {
		slots <- struct{}{}
		running.Go(func() {
			defer func() { <-slots }()
			if s.Type == ddi.DHCPType {
				now, err := dhcp()
				out[i] = compare(s, now, err)
				return
			}
			out[i] = c.seen(ctx, s, server)
		})
	}
	running.Wait()
	return out
}

func (c Config) seen(ctx context.Context, s ddi.SetChange, server string) SetAnswer {
	switch {
	case s.Type == ddi.AccessType:
		return c.Access.seen(ctx, s)
	case s.Type == ddi.ForwardType:
		return c.follows(ctx, s)
	case s.Type == ddi.PolicyType && server == c.Resolver:
		return c.obeys(ctx, s)
	case s.Type == ddi.PolicyType:
		return c.stores(ctx, s, server)
	}
	out := SetAnswer{Name: s.Name, Type: s.Type, Values: []string{}}
	typ, ok := dns.StringToType[s.Type]
	if !ok {
		n, err := strconv.ParseUint(strings.TrimPrefix(s.Type, "TYPE"), 10, 16)
		if err != nil {
			out.Problem = "unknown type"
			return out
		}
		typ = uint16(n)
	}
	r, err := c.askSet(ctx, server, s.Name, typ)
	if err != nil {
		out.Problem = err.Error()
		return out
	}
	got := ddi.Record{Name: s.Name, Type: s.Type}
	// A delegation is a referral, so its records and the addresses of its name
	// servers come beside the answer.
	for _, x := range slices.Concat(r.Answer, r.Ns, r.Extra) {
		h := x.Header()
		if ddi.CanonicalName(h.Name) != s.Name || h.Rrtype != typ {
			continue
		}
		if len(got.Values) == 0 || h.Ttl < out.TTL {
			out.TTL = h.Ttl
		}
		got.Values = append(got.Values, plainRecord(x))
	}
	if len(got.Values) == 0 {
		if ttl := negativeTTL(s.Name, r); ttl != nil {
			out.TTL = *ttl
		}
		switch {
		case s.After == nil:
			out.State = "new"
		case s.Before == nil:
			out.State = "old"
		default:
			out.State = "none"
		}
		return out
	}
	out.Values, out.State = ddi.SameSpelling([]ddi.Record{got})[0].Values, "other"
	// A cache counts down, so a resolver shows a lifetime up to the stored one.
	is := func(want *ddi.SetState) bool {
		return want != nil && slices.Equal(out.Values, want.Values) && (out.TTL == want.TTL || c.recurses(server) && out.TTL < want.TTL)
	}
	switch {
	case is(s.After):
		out.State = "new"
	case is(s.Before):
		out.State = "old"
	}
	return out
}

func (c Config) askSet(ctx context.Context, server, name string, typ uint16) (*dns.Msg, error) {
	m := new(dns.Msg).SetQuestion(name, typ)
	m.RecursionDesired = c.recurses(server)
	client := dns.Client{Timeout: 2 * time.Second}
	sign := func() {}
	if server == c.Authority && c.BIND != nil {
		// The answer must come from the same view as the transfer.
		key, err := c.BIND.readKey()
		if err != nil {
			return nil, errors.New("missing TSIG key")
		}
		client.TsigSecret = map[string]string{key.name: key.secret}
		sign = func() { m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix()) }
	}
	sign()
	r, err := exchange(ctx, client, m, server)
	if err == nil && r.Truncated {
		client.Net = "tcp"
		sign()
		r, err = exchange(ctx, client, m, server)
	}
	switch {
	case err != nil || r.Truncated || !r.Response || len(r.Question) != 1 || ddi.CanonicalName(r.Question[0].Name) != ddi.CanonicalName(name) || r.Question[0].Qtype != typ:
		return nil, errors.New("no usable answer")
	case r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError:
		return nil, errors.New("it answered " + dns.RcodeToString[r.Rcode])
	case !c.recurses(server) && !r.Authoritative && len(r.Ns) == 0:
		return nil, errors.New("it does not serve this zone")
	}
	return r, nil
}
