// SPDX-License-Identifier: BUSL-1.1

package provider

// Read-only NetBox 4 support through its documented REST API. Only GET is used.
// Anything that cannot become one complete device assignment stays occupied.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// NetBox names one server, a private token file and one routing table. VRF 0 is
// the global table. OwnerField selects a custom field in place of the tenant.
type NetBox struct {
	URL, TokenFile     string
	CAFile, OwnerField string `json:",omitempty"`
	VRF                int64  `json:",omitempty"`
	// Keep lists fields whose values are saved and exported with the plan:
	// description, comments or cf_NAME for a custom field.
	Keep []string `json:",omitempty"`
}

const (
	netboxSystem = "NetBox"
	netboxPage   = 250
	// The numbers of this many interfaces fit into one address line.
	netboxAsk = 200
	// So many requests run at the same time.
	netboxAtOnce = 4
	// One budget covers the whole read, within the 45 seconds of an API request.
	netboxBudget     = 30 * time.Second
	maxNetBoxObjects = 10000
	// Ranges come for the whole routing table, but only with a few fields each.
	// NetBox gives up to 1000 objects at once unless it is set otherwise.
	netboxBigPage   = 1000
	maxNetBoxRanges = 20000
	maxKeptValue    = 4096
)

var netboxKeep = regexp.MustCompile(`^(description|comments|cf_[a-z0-9_]{1,50})$`)

var netboxTag = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (n NetBox) validate() error {
	bad := errors.New("NetBox needs an https URL, or http on a literal loopback address, and an absolute token file")
	if !RestrictedURL(n.URL) || !strings.HasPrefix(n.TokenFile, "/") || n.VRF < 0 || (n.CAFile != "" && !strings.HasPrefix(n.CAFile, "/")) {
		return bad
	}
	for i, k := range n.Keep {
		if !netboxKeep.MatchString(k) || slices.Contains(n.Keep[:i], k) || len(n.Keep) > 20 {
			return errors.New("NetBox Keep takes up to 20 different fields: description, comments or cf_NAME for a custom field")
		}
	}
	return nil
}

type netboxReader struct {
	base, auth string
	client     http.Client
	lock       sync.Mutex
	read       []netboxListing
}

// netboxListing remembers what one listing returned and when each object was
// last changed.
type netboxListing struct {
	path    string
	query   url.Values
	changed map[int64]string
}

func (n NetBox) open() (*netboxReader, error) {
	raw, err := secret.Read(n.TokenFile)
	token := strings.TrimSpace(string(raw))
	if err != nil || len(token) < 20 || len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return nil, secret.Reason(err, "missing NetBox token")
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if n.CAFile != "" {
		pem, err := os.ReadFile(n.CAFile)
		conf.RootCAs = x509.NewCertPool()
		if err != nil || !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("missing NetBox certificate authority")
		}
	}
	// NetBox 4.5 introduced v2 tokens, which use the Bearer scheme.
	scheme := "Token "
	if strings.HasPrefix(token, "nbt_") {
		scheme = "Bearer "
	}
	return &netboxReader{base: strings.TrimSuffix(n.URL, "/") + "/api/", auth: scheme + token, client: http.Client{
		// No proxy, so the token only reaches the configured server.
		Transport:     &http.Transport{TLSClientConfig: conf},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (r *netboxReader) get(ctx context.Context, path string, query url.Values, out any) error {
	target := r.base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return errors.New("invalid NetBox request")
	}
	req.Header.Set("Authorization", r.auth)
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return errors.New("NetBox certificate is not trusted")
		}
		var slow interface{ Timeout() bool }
		if errors.As(err, &slow) && slow.Timeout() {
			return errors.New("NetBox did not answer in time")
		}
		return errors.New("NetBox unavailable")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return errors.New("NetBox refused this token")
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("NetBox HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber() // A custom field can hold a number that a float would round.
	if err != nil || len(body) > 8<<20 || decoder.Decode(out) != nil {
		return errors.New("invalid NetBox response")
	}
	return nil
}

const netboxRanges = "ipam/ip-ranges/"

var errNetBoxMoved = errors.New("NetBox changed during the read")

// each does the numbered parts of one job, a few at a time, so that a large
// prefix is read in time. It returns the first error.
func each(ctx context.Context, n int, do func(ctx context.Context, i int) error) (err error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	slots := make(chan struct{}, netboxAtOnce)
	var running sync.WaitGroup
	var first sync.Once
	for i := range n {
		slots <- struct{}{}
		running.Go(func() {
			defer func() { <-slots }()
			e := ctx.Err()
			if e == nil {
				e = do(ctx, i)
			}
			if e != nil {
				first.Do(func() { err = e })
				stop()
			}
		})
	}
	running.Wait()
	return err
}

// pages reads one listing completely. The server's next links are never
// followed. A total that moves or a page of another size means that the read is
// incomplete.
func (r *netboxReader) pages(ctx context.Context, path string, query url.Values, size, most int) ([]json.RawMessage, error) {
	type page struct {
		Count   *int
		Results []json.RawMessage
	}
	get := func(ctx context.Context, limit, offset int) (p page, err error) {
		q := maps.Clone(query)
		q.Set("limit", strconv.Itoa(limit))
		q.Set("offset", strconv.Itoa(offset))
		q.Set("ordering", "id")
		if err = r.get(ctx, path, q, &p); err == nil && (p.Count == nil || *p.Count < 0) {
			err = errNetBoxMoved
		}
		return p, err
	}
	first, err := get(ctx, size, 0)
	if err != nil {
		return nil, err
	}
	// NetBox may send fewer objects at once than asked for.
	total, step := *first.Count, len(first.Results)
	if total > most {
		return nil, fmt.Errorf("NetBox lists %d objects at %s, and zonectl reads up to %d", total, strings.Trim(path, "/"), most)
	}
	if step > total || step == 0 && total > 0 {
		return nil, errNetBoxMoved
	}
	if step == total {
		return first.Results, nil
	}
	rest := make([][]json.RawMessage, (total-1)/step)
	err = each(ctx, len(rest), func(ctx context.Context, i int) error {
		offset := (i + 1) * step
		p, err := get(ctx, step, offset)
		if err == nil && (*p.Count != total || len(p.Results) != min(step, total-offset)) {
			err = errNetBoxMoved
		}
		rest[i] = p.Results
		return err
	})
	return slices.Concat(append([][]json.RawMessage{first.Results}, rest...)...), err
}

// stamps returns when each object was last changed. An object that is listed
// twice moved between two pages.
func stamps(found []json.RawMessage) (map[int64]string, error) {
	out := make(map[int64]string, len(found))
	for _, raw := range found {
		var x struct {
			ID      int64
			Changed string `json:"last_updated"`
		}
		if json.Unmarshal(raw, &x) != nil {
			return nil, errors.New("invalid NetBox response")
		}
		if _, known := out[x.ID]; known || x.ID <= 0 {
			return nil, errNetBoxMoved
		}
		out[x.ID] = x.Changed
	}
	return out, nil
}

// list reads one kind of object. Call unchanged after the last list, because an
// object that came and one that went can cancel each other out between two pages.
func list[T any](ctx context.Context, r *netboxReader, path string, query url.Values) ([]T, error) {
	size, most := netboxPage, maxNetBoxObjects
	if path == netboxRanges {
		size, most = netboxBigPage, maxNetBoxRanges
	}
	found, err := r.pages(ctx, path, query, size, most)
	if err != nil {
		return nil, err
	}
	changed, err := stamps(found)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(found))
	for i, raw := range found {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if decoder.Decode(&out[i]) != nil {
			return nil, errors.New("invalid NetBox response")
		}
	}
	r.lock.Lock()
	defer r.lock.Unlock()
	r.read = append(r.read, netboxListing{path, query, changed})
	return out, nil
}

// unchanged lists everything once more, but only with the time of the last
// change. If nothing differs, all lists show the same moment.
func (r *netboxReader) unchanged(ctx context.Context) error {
	return each(ctx, len(r.read), func(ctx context.Context, i int) error {
		l := r.read[i]
		query := maps.Clone(l.query)
		query.Set("fields", "id,last_updated")
		found, err := r.pages(ctx, l.path, query, netboxBigPage, maxNetBoxRanges)
		if err != nil {
			return err
		}
		now, err := stamps(found)
		if err == nil && !maps.Equal(now, l.changed) {
			err = errNetBoxMoved
		}
		return err
	})
}

type netboxRef struct {
	ID   int64
	Name string
}
type netboxChoice struct{ Value string }
type netboxPrefix struct {
	ID     int64
	Prefix string
	VRF    *netboxRef
	Status netboxChoice
}
type netboxRange struct {
	ID         int64
	Start, End string
	VRF        *netboxRef
	Status     netboxChoice
}

func (r *netboxRange) UnmarshalJSON(b []byte) error {
	var v struct {
		ID     int64
		Start  string `json:"start_address"`
		End    string `json:"end_address"`
		VRF    *netboxRef
		Status netboxChoice
	}
	err := json.Unmarshal(b, &v)
	*r = netboxRange{v.ID, v.Start, v.End, v.VRF, v.Status}
	return err
}

type netboxIP struct {
	ID          int64
	Address     string
	VRF, Tenant *netboxRef
	Status      netboxChoice
	Role        *netboxChoice
	Description string
	Comments    string
	Type        *string         `json:"assigned_object_type"`
	ObjectID    *int64          `json:"assigned_object_id"`
	NATInside   json.RawMessage `json:"nat_inside"`
	DNSName     string          `json:"dns_name"`
	Tags        []struct{ Slug string }
	Custom      map[string]any `json:"custom_fields"`
}

// These lists leave out what NetBox would only compute for nothing. It ignores
// a field that a kind of interface does not have.
const (
	netboxIPFields   = "id,address,vrf,tenant,status,role,description,comments,assigned_object_type,assigned_object_id,nat_inside,dns_name,tags,custom_fields,last_updated"
	netboxPortFields = "id,name,device,virtual_machine,mac_address,mac_addresses,primary_mac_address,last_updated"
)

type netboxInterface struct {
	ID      int64
	Name    string
	Device  *netboxRef
	VM      *netboxRef        `json:"virtual_machine"`
	MACs    []json.RawMessage `json:"mac_addresses"`
	MAC     *string           `json:"mac_address"`
	Primary *struct {
		MAC string `json:"mac_address"`
	} `json:"primary_mac_address"`
}

// ReadPlan reads the site prefix from NetBox. The delegated range identifies
// a NetBox object that describes zonectl's own reservation range.
func (c Config) ReadPlan(ctx context.Context, delegated ddi.Range) (ddi.IPAM, error) {
	if c.External != nil {
		return c.externalPlan(ctx, delegated)
	}
	if c.NetBox == nil {
		return ddi.IPAM{}, errors.New("no external plan configured")
	}
	ctx, cancel := context.WithTimeout(ctx, netboxBudget)
	defer cancel()
	out, err := c.NetBox.read(ctx, c.Scope, delegated)
	out.Source = c.source(netboxSystem)
	if err != nil {
		out = ddi.IPAM{Source: out.Source}
		out.Source.Problem = err.Error()
	}
	return out, err
}

func (n NetBox) read(ctx context.Context, scope ddi.Scope, delegated ddi.Range) (ddi.IPAM, error) {
	out := ddi.IPAM{Rows: []ddi.IPAMRow{}, Occupied: []ddi.Occupied{}, Notes: []string{}}
	r, err := n.open()
	if err != nil {
		return out, err
	}
	defer r.client.CloseIdleConnections()
	var status struct {
		Version string `json:"netbox-version"`
	}
	if err := r.get(ctx, "status/", nil, &status); err != nil {
		return out, err
	}
	if !strings.HasPrefix(status.Version, "4.") {
		return out, errors.New("unsupported NetBox version")
	}
	out.Version = status.Version
	table := "null"
	out.Routing = "global"
	if n.VRF > 0 {
		table = strconv.FormatInt(n.VRF, 10)
		var vrf netboxRef
		if err := r.get(ctx, "ipam/vrfs/"+table+"/", nil, &vrf); err != nil {
			return out, err
		}
		if vrf.ID != n.VRF || vrf.Name == "" {
			return out, errors.New("NetBox VRF does not match")
		}
		out.Routing = "VRF " + table + " " + vrf.Name
	}
	// Check the routing table on every object as well as in the filter.
	here := func(v *netboxRef) bool { return v == nil && n.VRF == 0 || v != nil && v.ID == n.VRF }
	foreign := errors.New("NetBox returned an object outside this prefix or VRF")
	site := netip.MustParsePrefix(scope.Prefix)

	parents, err := list[netboxPrefix](ctx, r, "ipam/prefixes/", url.Values{"prefix": {scope.Prefix}, "vrf_id": {table}})
	if err != nil {
		return out, err
	}
	if len(parents) != 1 || parents[0].Prefix != scope.Prefix || !here(parents[0].VRF) {
		return out, errors.New("NetBox needs exactly one record for this prefix in this VRF")
	}
	out.PrefixID = parents[0].ID
	hold := func(lo, hi netip.Addr, object, name, device, reason string, kept map[string]string) {
		out.Occupied = append(out.Occupied, ddi.Occupied{First: lo.String(), Last: hi.String(), Object: object, Name: name, Device: device, Reason: reason, Kept: kept})
	}
	own := func(lo, hi netip.Addr, object string) bool {
		if lo.String() != delegated.First || hi.String() != delegated.Last {
			return false
		}
		out.Notes = append(out.Notes, object+" matches this site's reservation range and does not hold it.")
		return true
	}

	children, err := list[netboxPrefix](ctx, r, "ipam/prefixes/", url.Values{"within": {scope.Prefix}, "vrf_id": {table}})
	if err != nil {
		return out, err
	}
	for _, child := range children {
		p, err := netip.ParsePrefix(child.Prefix)
		if err != nil || !here(child.VRF) || p.Masked() != p || !site.Contains(p.Addr()) || p.Bits() <= site.Bits() {
			return out, foreign
		}
		object := fmt.Sprintf("prefix/%d", child.ID)
		if !own(p.Addr(), lastAddress(p), object) {
			hold(p.Addr(), lastAddress(p), object, "", "", "A child prefix covers these addresses.", nil)
		}
	}
	// NetBox finds a range by its parent only if both ends lie inside. One that
	// begins or ends elsewhere still covers addresses here.
	ranges, err := list[netboxRange](ctx, r, netboxRanges, url.Values{"family": {"4"}, "vrf_id": {table}, "fields": {"id,start_address,end_address,vrf,status,last_updated"}})
	if err != nil {
		return out, err
	}
	for _, v := range ranges {
		lo, e1 := netip.ParsePrefix(v.Start)
		hi, e2 := netip.ParsePrefix(v.End)
		if e1 != nil || e2 != nil || !here(v.VRF) || hi.Addr().Less(lo.Addr()) {
			return out, foreign
		}
		if hi.Addr().Less(site.Addr()) || lastAddress(site).Less(lo.Addr()) {
			continue
		}
		object := fmt.Sprintf("ip-range/%d", v.ID)
		if own(lo.Addr(), hi.Addr(), object) {
			continue
		}
		first, last, why := lo.Addr(), hi.Addr(), "A NetBox range with status "+v.Status.Value+" covers these addresses."
		if !site.Contains(first) || !site.Contains(last) {
			why += " It goes from " + first.String() + " to " + last.String() + "."
			if first.Less(site.Addr()) {
				first = site.Addr()
			}
			if lastAddress(site).Less(last) {
				last = lastAddress(site)
			}
		}
		hold(first, last, object, "", "", why, nil)
	}
	ips, err := list[netboxIP](ctx, r, "ipam/ip-addresses/", url.Values{"parent": {scope.Prefix}, "vrf_id": {table}, "fields": {netboxIPFields}})
	if err != nil {
		return out, err
	}
	devices, err := r.interfaces(ctx, "dcim/interfaces/", ips, "dcim.interface")
	if err != nil {
		return out, err
	}
	machines, err := r.interfaces(ctx, "virtualization/interfaces/", ips, "virtualization.vminterface")
	if err != nil {
		return out, err
	}
	if err := r.unchanged(ctx); err != nil {
		return out, err
	}
	// An address, name or device listed twice cannot be one device's intent.
	count := map[string]int{}
	type candidate struct {
		ip     netip.Addr
		row    ddi.IPAMRow
		reason string
	}
	var found []candidate
	for _, v := range ips {
		p, err := netip.ParsePrefix(v.Address)
		if err != nil || !here(v.VRF) || !site.Contains(p.Addr()) {
			return out, foreign
		}
		x := candidate{ip: p.Addr()}
		x.row, x.reason = n.assignment(scope, site, v, devices, machines)
		found = append(found, x)
		for _, k := range []string{"ip " + p.Addr().String(), "name " + x.row.Name, "device " + x.row.Device} {
			count[k]++
		}
	}
	for _, x := range found {
		a := x.row.Assignment
		if x.reason == "" && (count["ip "+x.ip.String()] > 1 || count["name "+a.Name] > 1 || count["device "+a.Device] > 1) {
			x.reason = "Another NetBox address repeats this address, name or device."
		}
		if x.reason != "" {
			hold(x.ip, x.ip, fmt.Sprintf("ip-address/%d", x.row.ID), a.Name, a.Device, x.reason, x.row.Kept)
			continue
		}
		out.Rows = append(out.Rows, x.row)
	}
	kept := "Unmapped field values stay in NetBox."
	if len(n.Keep) > 0 {
		kept = "Values are kept for " + strings.Join(n.Keep, ", ") + ". Other unmapped values stay in NetBox."
	}
	out.Notes = append(out.Notes,
		"NetBox omits objects this token cannot view. Confirm that it can view every prefix, range, address and interface in this scope.",
		kept+" zonectl never writes to NetBox.")
	out.Seal()
	return out, nil
}

func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

func (r *netboxReader) interfaces(ctx context.Context, path string, ips []netboxIP, kind string) (map[int64]netboxInterface, error) {
	var ids []string
	for _, v := range ips {
		if v.Type != nil && *v.Type == kind && v.ObjectID != nil {
			ids = append(ids, strconv.FormatInt(*v.ObjectID, 10))
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	parts := slices.Collect(slices.Chunk(ids, netboxAsk))
	found := make([][]netboxInterface, len(parts))
	err := each(ctx, len(parts), func(ctx context.Context, i int) (err error) {
		found[i], err = list[netboxInterface](ctx, r, path, url.Values{"id": parts[i], "fields": {netboxPortFields}})
		return err
	})
	out := map[int64]netboxInterface{}
	for _, v := range slices.Concat(found...) {
		out[v.ID] = v
	}
	return out, err
}

// assignment returns whatever identity it could read, with a reason when the
// record is incomplete. The caller holds the address in that case.
func (n NetBox) assignment(scope ddi.Scope, site netip.Prefix, v netboxIP, devices, machines map[int64]netboxInterface) (ddi.IPAMRow, string) {
	p := netip.MustParsePrefix(v.Address)
	row := ddi.IPAMRow{ID: v.ID, Unmapped: []string{}}
	row.Address = p.Addr().String()
	var reasons []string
	if v.DNSName != "" {
		name, err := ddi.Host(v.DNSName)
		if err != nil || !scope.InZone(name) {
			reasons = append(reasons, "Its DNS name is not a plain name in this zone.")
		} else {
			row.Name = name
		}
	} else {
		reasons = append(reasons, "It has no DNS name.")
	}
	var port netboxInterface
	known := false
	if v.Type != nil && v.ObjectID != nil {
		switch *v.Type {
		case "dcim.interface":
			port, known = devices[*v.ObjectID]
		case "virtualization.vminterface":
			port, known = machines[*v.ObjectID]
		}
	}
	if known {
		row.Interface = port.Name
		if port.Device != nil {
			row.Node = port.Device.Name
		} else if port.VM != nil {
			row.Node = port.VM.Name
		}
		raw := ""
		if port.Primary != nil {
			raw = port.Primary.MAC
		} else if port.MAC != nil {
			raw = *port.MAC
		}
		if mac, err := ddi.MAC(raw); err == nil {
			row.Device = mac
		}
		if len(port.MACs) > 1 {
			row.Unmapped = append(row.Unmapped, "other MAC addresses of its interface")
		}
	}
	if row.Device == "" {
		reasons = append(reasons, "It has no visible interface with a primary unicast MAC.")
	}
	if n.OwnerField != "" {
		row.Owner, _ = v.Custom[n.OwnerField].(string)
	} else if v.Tenant != nil {
		row.Owner = v.Tenant.Name
	}
	if row.Owner = strings.TrimSpace(row.Owner); row.Owner == "" {
		reasons = append(reasons, "It has no owner.")
	}
	if v.Status.Value != "active" {
		reasons = append(reasons, "Its status is "+v.Status.Value+".")
	}
	if v.Role != nil && v.Role.Value != "" {
		reasons = append(reasons, "Its role is "+v.Role.Value+".")
	}
	if p.Addr() == site.Addr() || p.Addr() == lastAddress(site) {
		reasons = append(reasons, "It is the network or broadcast address.")
	}
	var tags []string
	for _, t := range v.Tags {
		if netboxTag.MatchString(t.Slug) && len(tags) < 32 {
			tags = append(tags, t.Slug)
		} else {
			row.Unmapped = append(row.Unmapped, "tag "+t.Slug)
		}
	}
	slices.Sort(tags)
	row.Tags = strings.Join(slices.Compact(tags), " ")
	// Values stay in NetBox unless the profile names the field.
	extra := func(column, label string, value any) {
		if !slices.Contains(n.Keep, column) {
			row.Unmapped = append(row.Unmapped, label)
			return
		}
		text, ok := value.(string)
		if !ok {
			raw, _ := json.Marshal(value)
			text = string(raw)
		}
		if len(text) > maxKeptValue {
			row.Unmapped = append(row.Unmapped, label+" (too long to keep)")
			return
		}
		if row.Kept == nil {
			row.Kept = map[string]string{}
		}
		row.Kept[column] = text
	}
	if v.Description != "" {
		extra("description", "description", v.Description)
	}
	if v.Comments != "" {
		extra("comments", "comments", v.Comments)
	}
	if len(v.NATInside) > 0 && string(v.NATInside) != "null" {
		row.Unmapped = append(row.Unmapped, "nat_inside")
	}
	if p.Bits() != site.Bits() {
		row.Unmapped = append(row.Unmapped, fmt.Sprintf("mask length /%d", p.Bits()))
	}
	for k, value := range v.Custom {
		if value != nil && k != n.OwnerField {
			extra("cf_"+k, "custom field "+k, value)
		}
	}
	slices.Sort(row.Unmapped)
	return row, strings.Join(reasons, " ")
}
