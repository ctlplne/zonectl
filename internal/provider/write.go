// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	// PeerSocket is the write socket of the second server of a DHCP pair.
	PeerSocket string `json:",omitempty"`
	Exclusive  bool
	// UpdateKeyFile is the TSIG key for BIND 9 updates, when API is the update
	// address, or the write credential of a cloud DNS site, when API is empty.
	UpdateKeyFile string `json:",omitempty"`
	// Keys lets zonectl make and remove the signing keys of a PowerDNS site.
	Keys bool `json:",omitempty"`
	// zonesOnly marks the grant of a zone move, which never touches DHCP.
	zonesOnly bool
}

func (c Config) Writer(g Grant) (Config, error) {
	if (c.PeerSocket != "") != (g.PeerSocket != "") {
		return Config{}, ErrPairGrant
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
		c.BIND, c.Socket, c.PeerSocket = b, g.Socket, g.PeerSocket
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
		c.Cloud, c.Socket, c.PeerSocket = w, g.Socket, g.PeerSocket
		return c, c.Validate()
	}
	if g.UpdateKeyFile != "" {
		return Config{}, errors.New("an update key applies only to a BIND 9 or cloud DNS site")
	}
	c.API, c.Socket, c.PeerSocket = g.API, g.Socket, g.PeerSocket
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
	// Newer Kea versions add a hash of everything, also of what others own.
	delete(view, "hash")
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

var (
	// errThere means that a server is already as a change wants it.
	errThere = errors.New("nothing is left to change here")
	errMoved = moved{}
)

// moved means that Kea was not as it had been read before.
type moved struct{}

func (moved) Error() string {
	return "someone else changed Kea at this moment, so nothing was written. Repeat the step, which reads it again"
}

func (moved) Is(target error) bool { return target == ddi.ErrDrift }

// edited reads the configuration of one server and changes it in memory.
func (c Config) edited(ctx context.Context, edit func(map[string]any) error) (raw map[string]any, digest string, err error) {
	if err = c.kea(ctx, "config-get", nil, &raw); err != nil {
		return nil, "", err
	}
	digest = ddi.Fingerprint(raw)
	if masked(raw) {
		return nil, digest, errMasked
	}
	if why := c.half(raw); why != "" {
		return nil, digest, errors.New(why)
	}
	if err = edit(raw); err != nil {
		return nil, digest, err
	}
	// Newer Kea versions add a hash of the old configuration to what they return,
	// and that does not belong in the new one.
	delete(raw, "hash")
	return raw, digest, nil
}

// change tests and sets a new configuration at one server. In a pair, the other
// server has to accept the same change first, unless it has it already.
func (c Config) change(ctx context.Context, expected string, edit func(map[string]any) error) error {
	raw, digest, err := c.edited(ctx, edit)
	if digest != "" && digest != expected || errors.Is(err, errThere) {
		return errMoved
	}
	if err != nil {
		return err
	}
	if err = c.kea(ctx, "config-test", raw, nil); err != nil {
		return err
	}
	if c.PeerSocket != "" {
		partner := c.partner()
		theirs, _, err := partner.edited(ctx, edit)
		if err == nil {
			err = partner.kea(ctx, "config-test", theirs, nil)
		}
		if err != nil && !errors.Is(err, errThere) {
			return fmt.Errorf("the other server of the pair does not take this change, so nothing was written. %w", err)
		}
	}
	return c.covered(ctx, func() error { return c.setConfig(ctx, raw, digest) })
}

// setConfig gives Kea a new configuration if it still has the one from which the
// new one was made. The interface has no condition for that, so the exclusive grant
// has to cover the moment in between.
func (c Config) setConfig(ctx context.Context, raw map[string]any, digest string) error {
	var now map[string]any
	if err := c.kea(ctx, "config-get", nil, &now); err != nil {
		return err
	}
	if ddi.Fingerprint(now) != digest {
		return errMoved
	}
	return c.kea(ctx, "config-set", raw, nil)
}

// Reserve adds the reservation of one device at one server.
func (c Config) Reserve(ctx context.Context, a ddi.Assignment, expected string) error {
	return c.ReserveAll(ctx, []ddi.Assignment{a}, expected)
}

// ReserveAll adds the reservations that a server does not have yet, in one write.
func (c Config) ReserveAll(ctx context.Context, list []ddi.Assignment, expected string) error {
	return c.change(ctx, expected, func(raw map[string]any) error {
		sub, res, err := configParts(raw, c.Scope)
		if err != nil {
			return err
		}
		known := map[[3]string]bool{}
		for _, x := range res {
			m, _ := x.(map[string]any)
			device, _ := m["hw-address"].(string)
			address, _ := m["ip-address"].(string)
			if c.Scope.V6() {
				device, _ = m["duid"].(string)
				address = strings.Join(texts(m["ip-addresses"]), " ")
			}
			name, _ := m["hostname"].(string)
			known[[3]string{device, address, name}] = true
		}
		there := len(res)
		for _, a := range list {
			name := strings.TrimSuffix(a.Name, ".")
			if known[[3]string{a.Device, a.Address, name}] {
				continue
			}
			entry := map[string]any{"hw-address": a.Device, "ip-address": a.Address, "hostname": name}
			if c.Scope.V6() {
				entry = map[string]any{"duid": a.Device, "ip-addresses": []any{a.Address}, "hostname": name}
			}
			res = append(res, entry)
		}
		if len(res) == there {
			return errThere
		}
		sub["reservations"] = res
		return nil
	})
}

// Persist lets the DHCP server keep its present settings for its next start. In a
// pair both servers do.
func (c Config) Persist(ctx context.Context) error {
	if c.PeerSocket != "" {
		if err := c.partner().kea(ctx, "config-write", nil, nil); err != nil {
			return fmt.Errorf("the second server of the pair could not keep it. %w", err)
		}
	}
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
		account, z, e := c.cloudZone(zone)
		if e != nil {
			return e
		}
		return account.publish(ctx, z, name, typ, content, ttl)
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
		account, z, e := c.cloudZone(zone)
		if e != nil {
			return e
		}
		return account.withdraw(ctx, z, m)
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

// Unreserve removes the reservation of a retired device at one server.
func (c Config) Unreserve(ctx context.Context, p ddi.Plan, expected string) error {
	return c.change(ctx, expected, func(raw map[string]any) error {
		sub, res, err := configParts(raw, c.Scope)
		if err != nil {
			return err
		}
		keep := []any{}
		for _, r := range res {
			if ddi.Fingerprint(r) != p.Retirement.ReservationDigest {
				keep = append(keep, r)
			}
		}
		if len(keep) == len(res) {
			return errThere
		}
		sub["reservations"] = keep
		return nil
	})
}
