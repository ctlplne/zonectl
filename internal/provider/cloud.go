// SPDX-License-Identifier: BUSL-1.1

package provider

// Cloud DNS. One credential reads a forward and a reverse zone. A write needs a
// separate credential in the execution grant and a condition that the provider
// checks itself. Aliases, routing policies and proxied records are never changed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// Cloud names the provider account and zone identifiers.
//
//	route53     Forward and Reverse are hosted zone IDs
//	azure       Account is SUBSCRIPTION/RESOURCE_GROUP, zones are zone names
//	google      Account is the project, zones are managed zone names
//	cloudflare  Forward and Reverse are zone IDs
type Cloud struct {
	Provider, Forward, Reverse, CredentialFile string
	Account, Endpoint, TokenURL, CAFile        string `json:",omitempty"`
	Private                                    bool   `json:",omitempty"`
	managed                                    bool
	updateFile                                 string
}

var cloudNames = map[string]string{"route53": ddi.Route53, "azure": ddi.AzureDNS, "google": ddi.GoogleDNS, "cloudflare": ddi.Cloudflare}
var cloudEndpoints = map[string]string{"route53": "https://route53.amazonaws.com", "azure": "https://management.azure.com", "google": "https://dns.googleapis.com", "cloudflare": "https://api.cloudflare.com/client/v4"}

// ErrCloudGrant is returned when a write grant does not fit a cloud DNS site.
var ErrCloudGrant = errors.New("a cloud DNS grant needs an exclusive scope and an absolute update credential file separate from the read credential")

// ErrCloudflareReadOnly explains why no grant is accepted.
var ErrCloudflareReadOnly = errors.New("Cloudflare zones are read-only. Its API cannot refuse an update when another writer changed the name first")

type cloudZone struct{ id, name string }

// cloudAPI is what each provider implements. create and replace must fail with
// ErrPrerequisite if the provider finds another state than the one supplied.
type cloudAPI interface {
	list(context.Context, cloudZone) ([]ddi.Record, error)
	create(context.Context, cloudZone, ddi.Record) error
	replace(ctx context.Context, zone cloudZone, before, after ddi.Record) error
	apply(context.Context, cloudZone, []ddi.SetChange) error
}

func (c Cloud) validate() error {
	if cloudNames[c.Provider] == "" {
		return errors.New("cloud provider must be route53, azure, google or cloudflare")
	}
	plain := func(s, extra string) bool {
		return s != "" && len(s) <= 253 && strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789-"+extra) == "" && !strings.Contains(s, "..")
	}
	account := true
	switch c.Provider {
	case "azure":
		sub, group, ok := strings.Cut(c.Account, "/")
		account = ok && plain(sub, "") && plain(group, "._()")
	case "google":
		account = plain(c.Account, ".:")
	default:
		account = c.Account == ""
	}
	if !account || !plain(c.Forward, "._") || !plain(c.Reverse, "._") || c.Forward == c.Reverse || !strings.HasPrefix(c.CredentialFile, "/") ||
		(c.CAFile != "" && !strings.HasPrefix(c.CAFile, "/")) || (c.Endpoint != "" && !RestrictedURL(c.Endpoint)) || (c.TokenURL != "" && !RestrictedURL(c.TokenURL)) {
		return errors.New("a cloud DNS site needs an account if the provider uses one, two different zone identifiers, an absolute credential file and https endpoints")
	}
	if c.Provider == "cloudflare" && c.Private {
		return errors.New("Cloudflare zones are public")
	}
	return nil
}

func (c Cloud) system() string { return cloudNames[c.Provider] }

func (c Cloud) writer(g Grant) (*Cloud, error) {
	if c.Provider == "cloudflare" {
		return nil, ErrCloudflareReadOnly
	}
	if g.API != "" || !strings.HasPrefix(g.UpdateKeyFile, "/") || g.UpdateKeyFile == c.CredentialFile {
		return nil, ErrCloudGrant
	}
	c.managed, c.updateFile = true, g.UpdateKeyFile
	return &c, nil
}

func (c Cloud) zone(scope ddi.Scope, name string) (cloudZone, error) {
	switch name {
	case scope.Zone:
		return cloudZone{c.Forward, name}, nil
	case scope.Reverse:
		return cloudZone{c.Reverse, name}, nil
	}
	return cloudZone{}, errors.New("outside zone")
}

func (c Cloud) open(ctx context.Context, write bool) (cloudAPI, error) {
	file := c.CredentialFile
	if write {
		if c.updateFile == "" {
			return nil, ErrCloudGrant
		}
		file = c.updateFile
	}
	raw, err := secret.Read(file)
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		return nil, secret.Reason(err, "missing "+c.system()+" credential")
	}
	client, err := RestrictedClient(c.CAFile)
	if err != nil {
		return nil, err
	}
	base := c.Endpoint
	if base == "" {
		base = cloudEndpoints[c.Provider]
	}
	r := &remote{name: c.system(), base: trimSlash(base), client: client}
	switch c.Provider {
	case "route53":
		return newRoute53(r, raw, c.Private)
	case "azure":
		return newAzure(ctx, r, raw, c)
	case "google":
		return newGoogle(ctx, r, raw, c, write)
	}
	return newCloudflare(r, raw)
}

const cloudBudget = 30 * time.Second

func (c Cloud) read(ctx context.Context, z cloudZone) ([]ddi.Record, error) {
	ctx, cancel := context.WithTimeout(ctx, cloudBudget)
	defer cancel()
	api, err := c.open(ctx, false)
	if err != nil {
		return nil, err
	}
	return listZone(ctx, api, z)
}

// listZone checks what no provider response can be trusted to guarantee.
func listZone(ctx context.Context, api cloudAPI, z cloudZone) ([]ddi.Record, error) {
	records, err := api.list(ctx, z)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("empty zone response")
	}
	seen := map[string]bool{}
	for i := range records {
		r := &records[i]
		r.Zone, r.Name = z.name, strings.ToLower(dns.Fqdn(r.Name))
		if !dns.IsSubDomain(z.name, r.Name) {
			return nil, errors.New("out-of-zone record")
		}
		key := r.Name + " " + r.Type
		if seen[key] && r.Policy == "" {
			return nil, errors.New("the zone changed during the read")
		}
		seen[key] = true
		for n, v := range r.Values {
			if r.Type == "PTR" {
				v = dns.Fqdn(v)
			}
			r.Values[n] = plainValue(r.Type, v)
		}
		slices.Sort(r.Values)
		r.ManagedType = managedType(r.Type) && r.Policy == ""
	}
	return records, nil
}

// sameSpelled tells whether a set at the provider is the expected one in
// everything but spelling, such as the case of a name.
func sameSpelled(now, want ddi.Record) bool {
	x := ddi.SameSpelling([]ddi.Record{now, want})
	a, b := x[0], x[1]
	return a.Name == b.Name && a.Type == b.Type && a.TTL == b.TTL && a.Policy == "" && !a.HasComments && slices.Equal(a.Values, b.Values)
}

// exactly removes and adds sets in one step. Route 53 and Google Cloud DNS
// remove a set only if the request spells it as they store it. So if they refuse,
// read the sets once more and repeat the step in their spelling, provided that
// the sets are still the expected ones.
func exactly(ctx context.Context, api cloudAPI, z cloudZone, remove, add []ddi.Record, send func(remove, add []ddi.Record) error) error {
	err := send(remove, add)
	if !errors.Is(err, ErrPrerequisite) || len(remove) == 0 {
		return err
	}
	stored, e := api.list(ctx, z)
	if e != nil {
		return err
	}
	spelled, other := slices.Clone(remove), false
	for i, want := range remove {
		at := slices.IndexFunc(stored, func(x ddi.Record) bool { return sameSpelled(x, want) })
		if at < 0 {
			return err
		}
		other = other || !slices.Equal(stored[at].Values, want.Values)
		spelled[i].Values = stored[at].Values
	}
	if !other {
		return err
	}
	return send(spelled, add)
}

func (c Cloud) publish(ctx context.Context, z cloudZone, name, typ, value string, ttl uint32) error {
	ctx, cancel := context.WithTimeout(ctx, cloudBudget)
	defer cancel()
	api, err := c.open(ctx, true)
	if err != nil {
		return err
	}
	// The provider's own condition covers this name and type. Check other types
	// here, because a CNAME or alias must never gain a sibling.
	records, err := listZone(ctx, api, z)
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.Name == name && !r.Beside(typ) {
			return ErrPrerequisite
		}
	}
	return api.create(ctx, z, ddi.Record{Zone: z.name, Name: name, Type: typ, TTL: ttl, Values: []string{value}})
}

func (c Cloud) withdraw(ctx context.Context, z cloudZone, m ddi.Removal) error {
	if !managedType(m.Before.Type) || m.Before.Policy != "" || m.Before.HasComments {
		return errors.New("unexpected record type")
	}
	ctx, cancel := context.WithTimeout(ctx, cloudBudget)
	defer cancel()
	api, err := c.open(ctx, true)
	if err != nil {
		return err
	}
	return api.replace(ctx, z, m.Before, m.Updated())
}

func strictJSON(raw []byte, out any) error {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func fqdnValue(typ, v string) string {
	switch typ {
	case "PTR", "CNAME", "NS":
		return dns.Fqdn(v)
	}
	return v
}

// ---- Cloudflare: read-only

type cloudflare struct{ *remote }

func newCloudflare(r *remote, raw []byte) (cloudAPI, error) {
	var cred struct{ Token string }
	if strictJSON(raw, &cred) != nil || len(cred.Token) < 20 || strings.ContainsAny(cred.Token, " \r\n\t") {
		return nil, errors.New("missing Cloudflare credential")
	}
	r.sign = bearer(cred.Token)
	return cloudflare{r}, nil
}

func (c cloudflare) get(ctx context.Context, path string, query map[string][]string, out any) error {
	res, err := c.call(ctx, "GET", path, query, nil, nil)
	if err != nil {
		return err
	}
	if res.status != 200 {
		return c.problem(res)
	}
	if json.Unmarshal(res.body, out) != nil {
		return errors.New("invalid Cloudflare response")
	}
	return nil
}

func (c cloudflare) list(ctx context.Context, z cloudZone) ([]ddi.Record, error) {
	var zone struct {
		Success bool
		Result  struct{ ID, Name, Status string }
	}
	if err := c.get(ctx, "/zones/"+z.id, nil, &zone); err != nil {
		return nil, err
	}
	if !zone.Success || zone.Result.ID != z.id || dns.Fqdn(strings.ToLower(zone.Result.Name)) != z.name {
		return nil, errors.New("Cloudflare zone does not match this site")
	}
	if zone.Result.Status != "active" {
		return nil, errors.New("Cloudflare zone is not active")
	}
	type item struct {
		ID, Name, Type, Content, Comment string
		TTL                              uint32
		Proxied                          bool
		Priority                         *uint16
		Tags                             []string
	}
	sets := map[string]*ddi.Record{}
	var order []string
	ids := map[string]bool{}
	total := -1
	for page := 1; ; page++ {
		var out struct {
			Success bool
			Result  []item
			Info    struct {
				Pages int `json:"total_pages"`
				Total int `json:"total_count"`
			} `json:"result_info"`
		}
		if err := c.get(ctx, "/zones/"+z.id+"/dns_records", map[string][]string{"page": {fmt.Sprint(page)}, "per_page": {"100"}, "order": {"name"}}, &out); err != nil {
			return nil, err
		}
		if !out.Success || (total >= 0 && out.Info.Total != total) {
			return nil, errors.New("the zone changed during the read")
		}
		total = out.Info.Total
		for _, x := range out.Result {
			if x.ID == "" || ids[x.ID] {
				return nil, errors.New("the zone changed during the read")
			}
			ids[x.ID] = true
			policy, ttl := "", x.TTL
			if x.Proxied {
				policy = "proxy"
			}
			if ttl == 1 {
				ttl = 300 // Cloudflare's documented value for an automatic TTL.
			}
			value := fqdnValue(x.Type, x.Content)
			if x.Priority != nil && x.Type == "MX" {
				value = fmt.Sprintf("%d %s", *x.Priority, dns.Fqdn(x.Content))
			}
			key := strings.ToLower(x.Name) + " " + x.Type + " " + policy
			set := sets[key]
			if set == nil {
				set = &ddi.Record{Name: x.Name, Type: x.Type, TTL: ttl, Policy: policy}
				sets[key] = set
				order = append(order, key)
			}
			set.TTL = min(set.TTL, ttl)
			set.HasComments = set.HasComments || x.Comment != "" || len(x.Tags) > 0
			set.Values = append(set.Values, value)
		}
		if page >= out.Info.Pages {
			break
		}
		if len(out.Result) == 0 || page > 500 {
			return nil, errors.New("the zone changed during the read")
		}
	}
	if len(ids) != total {
		return nil, errors.New("the zone changed during the read")
	}
	records := make([]ddi.Record, 0, len(order))
	for _, k := range order {
		records = append(records, *sets[k])
	}
	return records, nil
}
func (cloudflare) create(context.Context, cloudZone, ddi.Record) error { return ErrCloudflareReadOnly }
func (cloudflare) replace(context.Context, cloudZone, ddi.Record, ddi.Record) error {
	return ErrCloudflareReadOnly
}
