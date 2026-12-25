// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

type Grant struct {
	Scope             ddi.Scope
	API, Socket, Lock string
	Exclusive         bool
	// UpdateKeyFile is the TSIG key for BIND 9 updates, when API is the update
	// address, or the write credential of a cloud DNS site, when API is empty.
	UpdateKeyFile string `json:",omitempty"`
	// Keys lets zonectl make and remove the signing keys of a PowerDNS site.
	Keys bool `json:",omitempty"`
	// zonesOnly marks the grant of a zone move, which never touches DHCP.
	zonesOnly bool
}

func (c Config) Writer(g Grant) (Config, error) {
	if c.PeerSocket != "" {
		return Config{}, errors.New("redundant DHCP is read-only")
	}
	if c.Windows != nil && (c.Windows.DNS || !g.zonesOnly) {
		return Config{}, errors.New("zonectl only reads Windows servers, so this site takes no write grant")
	}
	if !g.Exclusive || c.Scope != g.Scope || !strings.HasPrefix(g.Lock, "/") {
		return Config{}, errors.New("exclusive execution grant required for this scope")
	}
	if c.BIND != nil {
		b, err := c.BIND.writer(g)
		if err != nil {
			return Config{}, err
		}
		c.BIND, c.Socket = b, g.Socket
		return c, c.Validate()
	}
	if c.Scope.V6() && c.Cloud != nil && c.Cloud.Provider == "azure" {
		return Config{}, errors.New("IPv6 sites on Azure DNS are read-only")
	}
	if c.Cloud != nil {
		w, err := c.Cloud.writer(g)
		if err != nil {
			return Config{}, err
		}
		c.Cloud, c.Socket = w, g.Socket
		return c, c.Validate()
	}
	if g.UpdateKeyFile != "" {
		return Config{}, errors.New("an update key applies only to a BIND 9 or cloud DNS site")
	}
	c.API, c.Socket = g.API, g.Socket
	return c, c.Validate()
}

// configParts finds the one subnet this site owns. Other subnets may exist, but
// none may repeat its ID or overlap it. The returned map aliases raw.
func configParts(raw map[string]any, scope ddi.Scope) (map[string]any, []any, error) {
	bad := errors.New("this subnet is missing, ambiguous or overlapped in Kea")
	names := keaSections(scope)
	cfg, ok := raw[names.root].(map[string]any)
	if !ok {
		return nil, nil, bad
	}
	subs, ok := cfg[names.subnets].([]any)
	if !ok && cfg[names.subnets] != nil {
		return nil, nil, bad
	}
	own, err := netip.ParsePrefix(scope.Prefix)
	if err != nil {
		return nil, nil, bad
	}
	shared, err := sharedSubnets(cfg, names.subnets)
	if err != nil {
		return nil, nil, err
	}
	var sub map[string]any
	for _, x := range append(slices.Clone(subs), shared...) {
		s, ok := x.(map[string]any)
		text, _ := s["subnet"].(string)
		p, err := netip.ParsePrefix(text)
		if !ok || err != nil {
			return nil, nil, bad
		}
		if s["id"] == float64(scope.SubnetID) && text == scope.Prefix {
			if sub != nil {
				return nil, nil, bad
			}
			sub = s
		} else if s["id"] == float64(scope.SubnetID) || p.Overlaps(own) {
			return nil, nil, bad
		}
	}
	if sub == nil {
		return nil, nil, bad
	}
	res, ok := sub["reservations"].([]any)
	if !ok && sub["reservations"] != nil {
		return nil, nil, bad
	}
	return sub, res, nil
}
func sharedSubnets(cfg map[string]any, list string) ([]any, error) {
	var out []any
	networks, ok := cfg["shared-networks"].([]any)
	if !ok && cfg["shared-networks"] != nil {
		return nil, errors.New("malformed Kea shared networks")
	}
	for _, n := range networks {
		m, ok := n.(map[string]any)
		subs, listed := m[list].([]any)
		if !ok || !listed && m[list] != nil {
			return nil, errors.New("malformed Kea shared networks")
		}
		out = append(out, subs...)
	}
	return out, nil
}

// siteView reduces every other subnet to its identity. Its owner can then
// change it without invalidating plans here. Global settings stay complete.
func siteView(raw map[string]any, scope ddi.Scope) map[string]any {
	names := keaSections(scope)
	cfg := maps.Clone(raw[names.root].(map[string]any))
	reduce := func(list any) any {
		subs, ok := list.([]any)
		if !ok {
			return list
		}
		out := []any{}
		for _, x := range subs {
			s := x.(map[string]any)
			if s["id"] != float64(scope.SubnetID) {
				s = map[string]any{"id": s["id"], "subnet": s["subnet"]}
			}
			out = append(out, s)
		}
		return out
	}
	cfg[names.subnets] = reduce(cfg[names.subnets])
	if networks, ok := cfg["shared-networks"].([]any); ok && len(networks) > 0 {
		out := []any{}
		for _, n := range networks {
			m := n.(map[string]any)
			short := map[string]any{"name": m["name"], names.subnets: reduce(m[names.subnets])}
			subs, _ := m[names.subnets].([]any)
			if slices.ContainsFunc(subs, func(x any) bool { return x.(map[string]any)["id"] == float64(scope.SubnetID) }) {
				// The settings of our own shared network apply to this subnet.
				short = maps.Clone(m)
				short[names.subnets] = reduce(m[names.subnets])
			}
			out = append(out, short)
		}
		cfg["shared-networks"] = out
	}
	view := maps.Clone(raw)
	view[names.root] = cfg
	return view
}

// masked reports a value that a server replaced with asterisks, as some do for
// passwords. zonectl returns the whole configuration to Kea, so such a value
// would overwrite the real one.
func masked(v any) bool {
	switch x := v.(type) {
	case string:
		return len(x) > 2 && strings.Trim(x, "*") == ""
	case []any:
		return slices.ContainsFunc(x, masked)
	case map[string]any:
		for _, y := range x {
			if masked(y) {
				return true
			}
		}
	}
	return false
}

var errMasked = errors.New("Kea hides a password in its configuration, so writing it back would lose the real one")

// replace tests and sets a changed configuration. Newer Kea versions add a hash
// of the old one to what they return, and that does not belong in the new one.
func (c Config) replace(ctx context.Context, raw map[string]any) error {
	raw = maps.Clone(raw)
	delete(raw, "hash")
	if e := c.kea(ctx, "config-test", raw, nil); e != nil {
		return e
	}
	return c.kea(ctx, "config-set", raw, nil)
}

func (c Config) Reserve(ctx context.Context, a ddi.Assignment, expected string) error {
	var raw map[string]any
	if e := c.kea(ctx, "config-get", nil, &raw); e != nil {
		return e
	}
	if ddi.Fingerprint(raw) != expected {
		return errors.New("Kea changed after readback")
	}
	if masked(raw) {
		return errMasked
	}
	sub, res, e := configParts(raw, c.Scope)
	if e != nil {
		return e
	}
	entry := map[string]any{"hw-address": a.Device, "ip-address": a.Address, "hostname": strings.TrimSuffix(a.Name, ".")}
	if c.Scope.V6() {
		entry = map[string]any{"duid": a.Device, "ip-addresses": []any{a.Address}, "hostname": strings.TrimSuffix(a.Name, ".")}
	}
	sub["reservations"] = append(res, entry)
	return c.replace(ctx, raw)
}
func (c Config) Persist(ctx context.Context) error {
	return c.kea(ctx, "config-write", nil, nil)
}
func (c Config) Publish(ctx context.Context, a ddi.Assignment, reverse bool, ttl uint32) error {
	if !c.Scope.InZone(a.Name) {
		return errors.New("unexpected owner")
	}
	zone, name, typ, content := c.Scope.Zone, a.Name, ddi.AddressType(a.Address), a.Address
	if reverse {
		zone = c.Scope.Reverse
		name, _ = dns.ReverseAddr(a.Address)
		typ, content = "PTR", a.Name
	}
	if !dns.IsSubDomain(zone, name) {
		return errors.New("outside authorized zone")
	}
	if c.BIND != nil {
		if c.BIND.update == nil {
			return ErrBINDGrant
		}
		// Only the other address type of the same name may already be there.
		sets, e := c.ReadZone(ctx, zone)
		if e != nil {
			return e
		}
		sibling := false
		for _, set := range sets {
			if set.Name == name {
				if !set.Beside(typ) {
					return ErrPrerequisite
				}
				sibling = true
			}
		}
		return c.BIND.publish(ctx, zone, name, typ, content, ttl, sibling)
	}
	if c.Cloud != nil {
		z, e := c.Cloud.zone(c.Scope, zone)
		if e != nil {
			return e
		}
		return c.Cloud.publish(ctx, z, name, typ, content, ttl)
	}
	r, e := c.ReadZone(ctx, zone)
	if e != nil {
		return e
	}
	for _, set := range r {
		if set.Name == name && !set.Beside(typ) {
			return errors.New("owner already present, reconcile changes")
		}
	}
	rr := map[string]any{"name": name, "type": typ, "ttl": ttl, "changetype": "REPLACE", "records": []any{map[string]any{"content": content, "disabled": false}}}
	body, e := json.Marshal(map[string]any{"rrsets": []any{rr}})
	if e != nil {
		return e
	}
	_, e = c.power(ctx, http.MethodPatch, zone, body)
	return e
}

func (c Config) Withdraw(ctx context.Context, m ddi.Removal) error {
	zone := m.Before.Zone
	sets, e := c.ReadZone(ctx, zone)
	if e != nil {
		return e
	}
	complete, e := m.Match(sets)
	if e != nil {
		return e
	}
	if complete {
		return nil
	}
	if c.BIND != nil {
		return c.BIND.withdraw(ctx, m)
	}
	if c.Cloud != nil {
		z, e := c.Cloud.zone(c.Scope, zone)
		if e != nil {
			return e
		}
		return c.Cloud.withdraw(ctx, z, m)
	}
	rr := map[string]any{"name": m.Before.Name, "type": m.Before.Type, "changetype": "DELETE"}
	if len(m.After) > 0 {
		rr["changetype"] = "REPLACE"
		rr["ttl"] = m.Before.TTL
		records := []any{}
		for _, v := range m.After {
			records = append(records, map[string]any{"content": v, "disabled": false})
		}
		rr["records"] = records
	}
	body, e := json.Marshal(map[string]any{"rrsets": []any{rr}})
	if e != nil {
		return e
	}
	_, e = c.power(ctx, http.MethodPatch, zone, body)
	return e
}

func (c Config) Unreserve(ctx context.Context, p ddi.Plan, expected string) error {
	var raw map[string]any
	if e := c.kea(ctx, "config-get", nil, &raw); e != nil {
		return e
	}
	if ddi.Fingerprint(raw) != expected {
		return ddi.ErrDrift
	}
	if masked(raw) {
		return errMasked
	}
	sub, res, e := configParts(raw, c.Scope)
	if e != nil {
		return e
	}
	found := false
	keep := []any{}
	for _, r := range res {
		if ddi.Fingerprint(r) == p.Retirement.ReservationDigest {
			found = true
			continue
		}
		keep = append(keep, r)
	}
	if !found {
		return ddi.ErrDrift
	}
	sub["reservations"] = keep
	return c.replace(ctx, raw)
}
