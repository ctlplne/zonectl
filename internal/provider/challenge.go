// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// ChangeTXT adds or removes one validation value in a zone of this site. Where the
// provider supports it, the write fails if the set changed after this read.
func (c Config) ChangeTXT(ctx context.Context, name, value string, add bool) error {
	zone := c.named(name)
	if zone == "" || !ddi.ValidChallenge(value) {
		return errors.New("outside authorized zone")
	}
	records, err := c.ReadZone(ctx, zone)
	if err != nil {
		return err
	}
	before, after, done, err := ddi.EditTXT(records, zone, name, value, add)
	if err != nil || done {
		return err
	}
	switch {
	case c.BIND != nil:
		return c.BIND.changeTXT(ctx, zone, name, value, after.TTL, add)
	case c.Cloud != nil:
		account, z, err := c.cloudZone(zone)
		if err != nil {
			return err
		}
		return account.changeTXT(ctx, z, before, after)
	}
	rr := map[string]any{"name": name, "type": "TXT", "changetype": "DELETE"}
	if len(after.Values) > 0 {
		list := []any{}
		for _, v := range after.Values {
			list = append(list, map[string]any{"content": v, "disabled": false})
		}
		rr["changetype"], rr["ttl"], rr["records"] = "REPLACE", after.TTL, list
	}
	body, err := json.Marshal(map[string]any{"rrsets": []any{rr}})
	if err != nil {
		return err
	}
	_, err = c.power(ctx, http.MethodPatch, zone, body)
	return err
}

// changeTXT names only its own value. BIND leaves every other value alone, even
// one that was added after our read.
func (b BIND) changeTXT(ctx context.Context, zone, name, value string, ttl uint32, add bool) error {
	r, err := record(name, ttl, "TXT", `"`+value+`"`)
	if err != nil {
		return err
	}
	m := new(dns.Msg).SetUpdate(zone)
	if add {
		m.Insert([]dns.RR{r})
	} else {
		m.Remove([]dns.RR{r})
	}
	return b.send(ctx, m)
}

func (c Cloud) changeTXT(ctx context.Context, z cloudZone, before, after ddi.Record) error {
	if c.Provider == "azure" {
		return errors.New("validation values are not supported on Azure DNS yet")
	}
	ctx, cancel := context.WithTimeout(ctx, cloudBudget)
	defer cancel()
	api, err := c.open(ctx, true)
	if err != nil {
		return err
	}
	if len(before.Values) == 0 {
		return api.create(ctx, z, after)
	}
	return api.replace(ctx, z, before, after)
}

// SeesTXT asks every authoritative server of the zone whether it serves this
// value. Whoever validates can ask any of them. all tells that each one does, and
// none that no one does.
func (c Config) SeesTXT(ctx context.Context, name, value string) (all, none bool) {
	all, none = true, true
	for _, s := range c.Servers(c.named(name)) {
		if s.Role == "resolver" {
			continue
		}
		r, err := c.askSet(ctx, s.Address, name, dns.TypeTXT)
		if err != nil {
			return false, false
		}
		there := slices.ContainsFunc(r.Answer, func(x dns.RR) bool {
			t, ok := x.(*dns.TXT)
			return ok && strings.Join(t.Txt, "") == value
		})
		all, none = all && there, none && !there
	}
	return all, none
}
