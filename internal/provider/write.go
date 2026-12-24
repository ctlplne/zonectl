package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

type Grant struct {
	Scope             ddi.Scope
	API, Socket, Lock string
	Exclusive         bool
	// UpdateKeyFile is the TSIG key for BIND 9 updates. API is then the update address.
	UpdateKeyFile string `json:",omitempty"`
}

func (c Config) Writer(g Grant) (Config, error) {
	if c.PeerSocket != "" {
		return Config{}, errors.New("redundant DHCP is read-only")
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
	if g.UpdateKeyFile != "" {
		return Config{}, errors.New("an update key applies only to a BIND 9 site")
	}
	c.API, c.Socket = g.API, g.Socket
	return c, c.Validate()
}
func configParts(raw map[string]any, scope ddi.Scope) (map[string]any, []any, error) {
	bad := errors.New("outside dedicated Kea configuration")
	cfg, ok := raw["Dhcp4"].(map[string]any)
	if !ok {
		return nil, nil, bad
	}
	subs, ok := cfg["subnet4"].([]any)
	if !ok || len(subs) != 1 {
		return nil, nil, bad
	}
	sub, ok := subs[0].(map[string]any)
	if !ok || sub["id"] != float64(scope.SubnetID) || sub["subnet"] != scope.Prefix {
		return nil, nil, bad
	}
	res, ok := sub["reservations"].([]any)
	if !ok && sub["reservations"] != nil {
		return nil, nil, bad
	}
	return sub, res, nil
}
func (c Config) Reserve(ctx context.Context, a ddi.Assignment, expected string) error {
	var raw map[string]any
	if e := c.kea(ctx, "config-get", nil, &raw); e != nil {
		return e
	}
	if ddi.Fingerprint(raw) != expected {
		return errors.New("Kea changed after readback")
	}
	sub, res, e := configParts(raw, c.Scope)
	if e != nil {
		return e
	}
	sub["reservations"] = append(res, map[string]any{"hw-address": a.Device, "ip-address": a.Address, "hostname": strings.TrimSuffix(a.Name, ".")})
	if e = c.kea(ctx, "config-test", raw, nil); e != nil {
		return e
	}
	return c.kea(ctx, "config-set", raw, nil)
}
func (c Config) Persist(ctx context.Context) error {
	return c.kea(ctx, "config-write", nil, nil)
}
func (c Config) Publish(ctx context.Context, a ddi.Assignment, reverse bool) error {
	if !c.Scope.InZone(a.Name) {
		return errors.New("unexpected owner")
	}
	zone, name, typ, content := c.Scope.Zone, a.Name, "A", a.Address
	if reverse {
		zone = c.Scope.Reverse
		name, _ = dns.ReverseAddr(a.Address)
		typ, content = "PTR", a.Name
	}
	if !dns.IsSubDomain(zone, name) {
		return errors.New("outside authorized zone")
	}
	if c.BIND != nil {
		return c.BIND.publish(ctx, zone, name, typ, content, ddi.PublishTTL)
	}
	r, e := c.ReadZone(ctx, zone)
	if e != nil {
		return e
	}
	for _, set := range r {
		if set.Name == name {
			return errors.New("owner already present, reconcile changes")
		}
	}
	rr := map[string]any{"name": name, "type": typ, "ttl": ddi.PublishTTL, "changetype": "REPLACE", "records": []any{map[string]any{"content": content, "disabled": false}}}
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
	if e = c.kea(ctx, "config-test", raw, nil); e != nil {
		return e
	}
	return c.kea(ctx, "config-set", raw, nil)
}
