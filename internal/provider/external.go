// SPDX-License-Identifier: BUSL-1.1

package provider

// Read-only address plans from commercial DDI products. Only GET is used, apart
// from the BlueCat sign-in. The field names come from public documentation and,
// where vendors publish none, from their client libraries. Anything unexpected
// is held or refused.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// External names one product, its API address and the address space to read.
//
//	infoblox     URL ends in /wapi/vX.Y and Space is the network view
//	bluecat      URL is the server and Space is the configuration
//	efficientip  URL is the server and Space is the site (IP space)
type External struct {
	Product, URL, CredentialFile, Space, OwnerField string
	CAFile                                          string `json:",omitempty"`
}

var externalNames = map[string]string{"infoblox": "Infoblox", "bluecat": "BlueCat", "efficientip": "EfficientIP"}

func (x External) validate() error {
	word := func(s string) bool {
		return s != "" && len(s) <= 64 && strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789 ._-") == "" && strings.TrimSpace(s) == s
	}
	if externalNames[x.Product] == "" || !RestrictedURL(x.URL) || !strings.HasPrefix(x.CredentialFile, "/") || !word(x.Space) || !word(x.OwnerField) || (x.CAFile != "" && !strings.HasPrefix(x.CAFile, "/")) {
		return errors.New("an external plan needs infoblox, bluecat or efficientip, an https URL, an absolute credential file, a space and an owner field")
	}
	return nil
}

// PlanSystem names the product that owns this site's address plan, if any.
func (c Config) PlanSystem() string {
	switch {
	case c.NetBox != nil:
		return netboxSystem
	case c.External != nil:
		return externalNames[c.External.Product]
	}
	return ""
}

// foreignAddress is one address as a product describes it. A Hold reason means
// it is in use but cannot become one device assignment.
type foreignAddress struct {
	ref, address, name, mac, owner, hold string
	unmapped                             []string
}
type foreignRange struct{ ref, first, last, reason string }
type foreignPlan struct {
	version, network string
	addresses        []foreignAddress
	ranges           []foreignRange
}

func (x External) read(ctx context.Context, scope ddi.Scope, delegated ddi.Range) (ddi.IPAM, error) {
	out := ddi.IPAM{Rows: []ddi.IPAMRow{}, Occupied: []ddi.Occupied{}, Notes: []string{}}
	raw, err := secret.Read(x.CredentialFile)
	var cred struct{ Username, Password string }
	if err != nil || strictJSON(raw, &cred) != nil || cred.Username == "" || cred.Password == "" {
		return out, secret.Reason(err, "missing "+externalNames[x.Product]+" credential")
	}
	client, err := RestrictedClient(x.CAFile)
	if err != nil {
		return out, err
	}
	r := &remote{name: externalNames[x.Product], base: trimSlash(x.URL), client: client}
	basic := base64.StdEncoding.EncodeToString([]byte(cred.Username + ":" + cred.Password))
	r.sign = func(req *http.Request, _ []byte) error { req.Header.Set("Authorization", "Basic "+basic); return nil }
	var fetch func(context.Context) (foreignPlan, error)
	switch x.Product {
	case "infoblox":
		fetch = func(ctx context.Context) (foreignPlan, error) { return x.infoblox(ctx, r, scope) }
	case "bluecat":
		if err := bluecatSession(ctx, r, cred.Username, cred.Password); err != nil {
			return out, err
		}
		fetch = func(ctx context.Context) (foreignPlan, error) { return x.bluecat(ctx, r, scope) }
	case "efficientip":
		r.sign = func(req *http.Request, _ []byte) error {
			req.Header.Set("X-IPM-Username", base64.StdEncoding.EncodeToString([]byte(cred.Username)))
			req.Header.Set("X-IPM-Password", base64.StdEncoding.EncodeToString([]byte(cred.Password)))
			return nil
		}
		fetch = func(ctx context.Context) (foreignPlan, error) { return x.efficientip(ctx, r, scope) }
	}
	// These APIs give no revision to compare pages against. Two equal reads show
	// that nothing moved between pages.
	plan, err := fetch(ctx)
	if err != nil {
		return out, err
	}
	again, err := fetch(ctx)
	if err != nil {
		return out, err
	}
	if fmt.Sprintf("%#v", plan) != fmt.Sprintf("%#v", again) {
		return out, errors.New(externalNames[x.Product] + " changed during the read")
	}
	out.Version, out.Routing = plan.version, x.Space
	return plan.assemble(out, scope, delegated, externalNames[x.Product])
}

func (p foreignPlan) assemble(out ddi.IPAM, scope ddi.Scope, delegated ddi.Range, product string) (ddi.IPAM, error) {
	site := netip.MustParsePrefix(scope.Prefix)
	foreign := errors.New(product + " returned an object outside this prefix")
	hold := func(lo, hi, ref, name, device, reason string) {
		out.Occupied = append(out.Occupied, ddi.Occupied{First: lo, Last: hi, Object: ref, Name: name, Device: device, Reason: reason})
	}
	for _, r := range p.ranges {
		lo, e1 := netip.ParseAddr(strings.TrimSpace(r.first))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(r.last))
		if e1 != nil || e2 != nil || !site.Contains(lo) || !site.Contains(hi) || hi.Less(lo) {
			return out, foreign
		}
		if lo.String() == delegated.First && hi.String() == delegated.Last {
			out.Notes = append(out.Notes, r.ref+" matches this site's reservation range and does not hold it.")
			continue
		}
		hold(lo.String(), hi.String(), r.ref, "", "", r.reason)
	}
	count := map[string]int{}
	rows := make([]ddi.IPAMRow, len(p.addresses))
	reasons := make([][]string, len(p.addresses))
	for i, a := range p.addresses {
		ip, err := netip.ParseAddr(a.address)
		if err != nil || !site.Contains(ip) {
			return out, foreign
		}
		row := ddi.IPAMRow{Ref: a.ref, Unmapped: append([]string{}, a.unmapped...)}
		slices.Sort(row.Unmapped)
		row.Address, row.Owner = ip.String(), strings.TrimSpace(a.owner)
		why := []string{}
		if a.hold != "" {
			why = append(why, a.hold)
		}
		if name, err := ddi.Host(a.name); err == nil && scope.InZone(name) {
			row.Name = name
		} else {
			why = append(why, "It has no plain DNS name in this zone.")
		}
		if mac, err := ddi.MAC(a.mac); err == nil {
			row.Device = mac
		} else {
			why = append(why, "It has no unicast MAC address.")
		}
		if row.Owner == "" {
			why = append(why, "It has no owner.")
		}
		if ip == site.Addr() || ip == lastAddress(site) {
			why = append(why, "It is the network or broadcast address.")
		}
		rows[i], reasons[i] = row, why
		for _, k := range []string{"ip " + row.Address, "name " + row.Name, "device " + row.Device} {
			count[k]++
		}
	}
	for i, row := range rows {
		if len(reasons[i]) == 0 && (count["ip "+row.Address] > 1 || count["name "+row.Name] > 1 || count["device "+row.Device] > 1) {
			reasons[i] = append(reasons[i], "Another record repeats this address, name or device.")
		}
		if len(reasons[i]) > 0 {
			hold(row.Address, row.Address, row.Ref, row.Name, row.Device, strings.Join(reasons[i], " "))
			continue
		}
		out.Rows = append(out.Rows, row)
	}
	out.Notes = append(out.Notes,
		product+" may leave out objects this account cannot view. Confirm that it can view the whole network.",
		"Unmapped field values stay in "+product+". zonectl never writes to it.",
		"This import was tested against an imitation of the API, not a "+product+" system. Compare it with the product before you rely on it.")
	out.Network = p.network
	out.Seal()
	return out, nil
}

func (r *remote) fetch(ctx context.Context, path string, query url.Values, out any) (bool, error) {
	res, err := r.call(ctx, "GET", path, query, map[string]string{"Accept": "application/json"}, nil)
	if err != nil {
		return false, err
	}
	if res.status == http.StatusNoContent {
		return false, nil
	}
	if res.status != 200 {
		return false, r.problem(res)
	}
	if json.Unmarshal(res.body, out) != nil {
		return false, errors.New("invalid " + r.name + " response")
	}
	return true, nil
}

// Larger imports were not tried, because these products were only imitated.
const (
	externalPage       = 100
	maxExternalObjects = 2000
)

// ---- Infoblox NIOS WAPI

type wapiAttrs map[string]struct{ Value any }

func (a wapiAttrs) text(name string) string {
	s, _ := a[name].Value.(string)
	return s
}
func (a wapiAttrs) others(name string) []string {
	var out []string
	for k := range a {
		if k != name {
			out = append(out, "attribute "+k)
		}
	}
	slices.Sort(out) // Two reads are compared, and a map has no order.
	return out
}

func wapiAll[T any](ctx context.Context, r *remote, object string, query url.Values) ([]T, error) {
	q := url.Values{"_paging": {"1"}, "_return_as_object": {"1"}, "_max_results": {strconv.Itoa(externalPage)}}
	for k, v := range query {
		q[k] = v
	}
	var out []T
	seen := map[string]bool{}
	for {
		var page struct {
			Result []T
			Next   string `json:"next_page_id"`
		}
		if _, err := r.fetch(ctx, "/"+object, q, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Result...)
		if page.Next == "" {
			return out, nil
		}
		if seen[page.Next] || len(out) > maxExternalObjects {
			return nil, errors.New("invalid Infoblox response")
		}
		seen[page.Next] = true
		q.Set("_page_id", page.Next)
	}
}

func (x External) infoblox(ctx context.Context, r *remote, scope ddi.Scope) (foreignPlan, error) {
	var p foreignPlan
	p.version = "WAPI " + x.URL[strings.LastIndex(trimSlash(x.URL), "/")+1:]
	in := func(fields string) url.Values {
		return url.Values{"network": {scope.Prefix}, "network_view": {x.Space}, "_return_fields": {fields}}
	}
	networks, err := wapiAll[struct {
		Ref     string `json:"_ref"`
		Network string
	}](ctx, r, "network", in("network"))
	if err != nil {
		return p, err
	}
	if len(networks) != 1 || networks[0].Network != scope.Prefix {
		return p, errors.New("Infoblox needs exactly one record for this network in this view")
	}
	p.network = networks[0].Ref
	ranges, err := wapiAll[struct {
		Ref   string `json:"_ref"`
		Start string `json:"start_addr"`
		End   string `json:"end_addr"`
	}](ctx, r, "range", in("start_addr,end_addr"))
	if err != nil {
		return p, err
	}
	for _, v := range ranges {
		p.ranges = append(p.ranges, foreignRange{v.Ref, v.Start, v.End, "A DHCP range covers these addresses."})
	}
	type fixed struct {
		Ref     string `json:"_ref"`
		IP      string `json:"ipv4addr"`
		MAC     string
		Name    string
		Match   string `json:"match_client"`
		Comment string
		Disable bool
		Attrs   wapiAttrs `json:"extattrs"`
	}
	fixeds, err := wapiAll[fixed](ctx, r, "fixedaddress", in("ipv4addr,mac,name,match_client,comment,disable,extattrs"))
	if err != nil {
		return p, err
	}
	done := map[string]bool{}
	add := func(a foreignAddress) {
		if ip, err := netip.ParseAddr(a.address); err == nil {
			done[ip.String()] = true
		}
		p.addresses = append(p.addresses, a)
	}
	for _, f := range fixeds {
		a := foreignAddress{ref: f.Ref, address: f.IP, name: f.Name, mac: f.MAC, owner: f.Attrs.text(x.OwnerField), unmapped: f.Attrs.others(x.OwnerField)}
		if f.Comment != "" {
			a.unmapped = append(a.unmapped, "comment")
		}
		if f.Match != "MAC_ADDRESS" {
			a.hold = "It is matched by " + f.Match + ", not by a MAC address."
		} else if f.Disable {
			a.hold = "The fixed address is disabled."
		}
		add(a)
	}
	// Host records search by address text. Narrow it by the fixed octets here
	// and check each address below.
	pieces := strings.Split(scope.Prefix[:strings.Index(scope.Prefix, "/")], ".")
	octets := netip.MustParsePrefix(scope.Prefix).Bits() / 8
	type host struct {
		Ref     string `json:"_ref"`
		Name    string
		Comment string
		Attrs   wapiAttrs `json:"extattrs"`
		IPs     []struct {
			IP   string `json:"ipv4addr"`
			MAC  string
			DHCP bool `json:"configure_for_dhcp"`
		} `json:"ipv4addrs"`
	}
	hosts, err := wapiAll[host](ctx, r, "record:host", url.Values{"network_view": {x.Space}, "ipv4addr~": {"^" + strings.Join(pieces[:octets], `\.`) + `\.`}, "_return_fields": {"name,comment,extattrs,ipv4addrs"}})
	if err != nil {
		return p, err
	}
	site := netip.MustParsePrefix(scope.Prefix)
	for _, h := range hosts {
		for _, v := range h.IPs {
			ip, err := netip.ParseAddr(v.IP)
			if err != nil {
				return p, errors.New("invalid Infoblox response")
			}
			if !site.Contains(ip) {
				continue
			}
			a := foreignAddress{ref: h.Ref, address: v.IP, name: h.Name, mac: v.MAC, owner: h.Attrs.text(x.OwnerField), unmapped: h.Attrs.others(x.OwnerField)}
			if h.Comment != "" {
				a.unmapped = append(a.unmapped, "comment")
			}
			if len(h.IPs) > 1 {
				a.hold = "The host record has several addresses."
			}
			add(a)
		}
	}
	// Everything else that Infoblox reports as used is held.
	used, err := wapiAll[struct {
		IP       string `json:"ip_address"`
		MAC      string `json:"mac_address"`
		Names    []string
		Types    []string
		Conflict bool `json:"is_conflict"`
	}](ctx, r, "ipv4address", url.Values{"network": {scope.Prefix}, "network_view": {x.Space}, "status": {"USED"}, "_return_fields": {"ip_address,mac_address,names,types,is_conflict"}})
	if err != nil {
		return p, err
	}
	for _, u := range used {
		ip, err := netip.ParseAddr(u.IP)
		if err != nil {
			return p, errors.New("invalid Infoblox response")
		}
		if u.Conflict {
			for i := range p.addresses {
				if p.addresses[i].address == ip.String() {
					p.addresses[i].hold = "Infoblox reports a conflict on this address."
				}
			}
		}
		if done[ip.String()] {
			continue
		}
		name := ""
		if len(u.Names) == 1 {
			name = u.Names[0]
		}
		p.addresses = append(p.addresses, foreignAddress{ref: "ipv4address/" + ip.String(), address: u.IP, name: name, mac: u.MAC, hold: "Infoblox marks it as used (" + strings.Join(u.Types, ", ") + ")."})
	}
	return p, nil
}

// ---- BlueCat Address Manager REST v2

func bluecatSession(ctx context.Context, r *remote, user, password string) error {
	body, _ := json.Marshal(map[string]string{"username": user, "password": password})
	anonymous := *r
	anonymous.sign = func(*http.Request, []byte) error { return nil }
	res, err := anonymous.call(ctx, "POST", "/api/v2/sessions", nil, map[string]string{"Content-Type": "application/json"}, body)
	if err != nil {
		return err
	}
	var out struct {
		Token string `json:"basicAuthenticationCredentials"`
		State string
	}
	if res.status == 401 || res.status == 403 {
		return errors.New("BlueCat refused these credentials")
	}
	if res.status != 201 || json.Unmarshal(res.body, &out) != nil || out.Token == "" || strings.ContainsAny(out.Token, " \r\n\t") {
		return errors.New("invalid BlueCat response")
	}
	r.sign = func(req *http.Request, _ []byte) error {
		req.Header.Set("Authorization", "Basic "+out.Token)
		return nil
	}
	return nil
}

func bluecatAll[T any](ctx context.Context, r *remote, path, filter string) ([]T, error) {
	var out []T
	for {
		q := url.Values{"limit": {strconv.Itoa(externalPage)}, "offset": {strconv.Itoa(len(out))}, "orderBy": {"asc(id)"}}
		if filter != "" {
			q.Set("filter", filter)
		}
		var page struct{ Data []T }
		if _, err := r.fetch(ctx, "/api/v2"+path, q, &page); err != nil {
			return nil, err
		}
		out = append(out, page.Data...)
		// The documentation names no total. Read on until a page is empty.
		if len(page.Data) == 0 {
			return out, nil
		}
		if len(out) > maxExternalObjects {
			return nil, errors.New("BlueCat result exceeds the read limit")
		}
	}
}

func (x External) bluecat(ctx context.Context, r *remote, scope ddi.Scope) (foreignPlan, error) {
	p := foreignPlan{version: "REST v2"}
	networks, err := bluecatAll[struct {
		ID            int64
		Range         string
		Configuration struct{ Name string }
	}](ctx, r, "/networks", "configuration.name:'"+x.Space+"' and range:'"+scope.Prefix+"'")
	if err != nil {
		return p, err
	}
	if len(networks) != 1 || networks[0].Range != scope.Prefix || networks[0].Configuration.Name != x.Space {
		return p, errors.New("BlueCat needs exactly one record for this network in this configuration")
	}
	id := strconv.FormatInt(networks[0].ID, 10)
	p.network = "network/" + id
	ranges, err := bluecatAll[struct {
		ID    int64
		Range string
	}](ctx, r, "/networks/"+id+"/ranges", "")
	if err != nil {
		return p, err
	}
	for _, v := range ranges {
		lo, hi, ok := strings.Cut(v.Range, "-")
		if !ok {
			return p, errors.New("invalid BlueCat response")
		}
		p.ranges = append(p.ranges, foreignRange{fmt.Sprintf("range/%d", v.ID), lo, hi, "A DHCP range covers these addresses."})
	}
	addresses, err := bluecatAll[struct {
		ID                   int64
		Address, Name, State string
		MAC                  *struct{ Address string } `json:"macAddress"`
		Fields               map[string]any            `json:"userDefinedFields"`
	}](ctx, r, "/networks/"+id+"/addresses", "")
	if err != nil {
		return p, err
	}
	for _, v := range addresses {
		switch v.State {
		case "UNASSIGNED", "DHCP_FREE":
			continue
		}
		a := foreignAddress{ref: fmt.Sprintf("address/%d", v.ID), address: v.Address, name: v.Name}
		a.owner, _ = v.Fields[x.OwnerField].(string)
		for k, value := range v.Fields {
			if k != x.OwnerField && value != nil && value != "" {
				a.unmapped = append(a.unmapped, "field "+k)
			}
		}
		slices.Sort(a.unmapped)
		if v.MAC != nil {
			a.mac = strings.ReplaceAll(v.MAC.Address, "-", ":")
		}
		if v.State != "STATIC" && v.State != "DHCP_RESERVED" {
			a.hold = "Its state is " + v.State + "."
		}
		p.addresses = append(p.addresses, a)
	}
	return p, nil
}

// ---- EfficientIP SOLIDserver

func solidAll[T any](ctx context.Context, r *remote, service, where, order string) ([]T, error) {
	var out []T
	for {
		var page []T
		if _, err := r.fetch(ctx, "/rest/"+service, url.Values{"WHERE": {where}, "ORDERBY": {order}, "limit": {strconv.Itoa(externalPage)}, "offset": {strconv.Itoa(len(out))}}, &page); err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) == 0 {
			return out, nil
		}
		if len(out) > maxExternalObjects {
			return nil, errors.New("EfficientIP result exceeds the read limit")
		}
	}
}

var digits = regexp.MustCompile(`^[0-9]{1,18}$`)

func (x External) efficientip(ctx context.Context, r *remote, scope ddi.Scope) (foreignPlan, error) {
	p := foreignPlan{version: "REST"}
	site := netip.MustParsePrefix(scope.Prefix)
	size := 1 << (32 - site.Bits())
	networks, err := solidAll[struct {
		ID    string `json:"subnet_id"`
		Start string `json:"start_hostaddr"`
		Size  string `json:"subnet_size"`
		Site  string `json:"site_name"`
	}](ctx, r, "ip_block_subnet_list", fmt.Sprintf("site_name='%s' and start_hostaddr='%s' and subnet_size='%d' and is_terminal='1'", x.Space, site.Addr(), size), "subnet_id")
	if err != nil {
		return p, err
	}
	if len(networks) != 1 || networks[0].Start != site.Addr().String() || networks[0].Size != strconv.Itoa(size) || networks[0].Site != x.Space || !digits.MatchString(networks[0].ID) {
		return p, errors.New("EfficientIP needs exactly one terminal network for this prefix in this space")
	}
	where := "subnet_id='" + networks[0].ID + "'"
	p.network = "subnet/" + networks[0].ID
	pools, err := solidAll[struct {
		ID    string `json:"pool_id"`
		Start string `json:"start_hostaddr"`
		End   string `json:"end_hostaddr"`
	}](ctx, r, "ip_pool_list", where, "pool_id")
	if err != nil {
		return p, err
	}
	for _, v := range pools {
		p.ranges = append(p.ranges, foreignRange{"pool/" + v.ID, v.Start, v.End, "An address pool covers these addresses."})
	}
	addresses, err := solidAll[struct {
		ID     string `json:"ip_id"`
		IP     string `json:"hostaddr"`
		MAC    string `json:"mac_addr"`
		Name   string `json:"name"`
		Type   string `json:"type"`
		Params string `json:"ip_class_parameters"`
	}](ctx, r, "ip_address_list", where, "ip_id")
	if err != nil {
		return p, err
	}
	for _, v := range addresses {
		if v.Type == "free" {
			continue
		}
		params, err := url.ParseQuery(v.Params)
		if err != nil {
			return p, errors.New("invalid EfficientIP response")
		}
		a := foreignAddress{ref: "ip/" + v.ID, address: v.IP, name: v.Name, mac: v.MAC, owner: params.Get(x.OwnerField)}
		// The product writes an EIP placeholder when it knows no MAC address.
		if strings.HasPrefix(strings.ToUpper(v.MAC), "EIP:") {
			a.mac = ""
		}
		for k, value := range params {
			if k != x.OwnerField && len(value) > 0 && value[0] != "" {
				a.unmapped = append(a.unmapped, "parameter "+k)
			}
		}
		slices.Sort(a.unmapped)
		if v.Type != "ip" {
			a.hold = "Its type is " + v.Type + "."
		}
		p.addresses = append(p.addresses, a)
	}
	return p, nil
}

func (c Config) externalPlan(ctx context.Context, delegated ddi.Range) (ddi.IPAM, error) {
	ctx, cancel := context.WithTimeout(ctx, netboxBudget)
	defer cancel()
	out, err := c.External.read(ctx, c.Scope, delegated)
	at := time.Now().UTC()
	out.Source = c.source(c.PlanSystem())
	out.Source.Observed = at
	if err != nil {
		out = ddi.IPAM{Source: out.Source}
		out.Source.Problem = err.Error()
	}
	return out, err
}
