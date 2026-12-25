// SPDX-License-Identifier: BUSL-1.1

// Package provider connects to explicitly configured, site-local services.
// The Kea socket may expose other subnets. Each site uses exactly one of them.
package provider

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

type Config struct {
	BIND       *BIND     `json:",omitempty"`
	Windows    *Windows  `json:",omitempty"`
	NetBox     *NetBox   `json:",omitempty"`
	External   *External `json:",omitempty"`
	Cloud      *Cloud    `json:",omitempty"`
	PeerSocket string    `json:",omitempty"`
	Views      []View    `json:",omitempty"`
	Secondary  string    `json:",omitempty"`
	RecordTTL  uint32    `json:",omitempty"`
	// Policy names the response policy zone that the site's resolver loads from
	// the same DNS server.
	Policy string `json:",omitempty"`
	// Access is the API of a PowerDNS Recursor, which tells and changes who may
	// ask it.
	Access *ResolverAPI `json:",omitempty"`
	// Zones are further zones at the same DNS provider, such as a public one.
	Zones                                     []MoreZone `json:",omitempty"`
	Scope                                     ddi.Scope
	API, KeyFile, Socket, Authority, Resolver string
}
type Zone struct {
	Name   string
	Serial uint32
	RRSets []struct {
		Comments   []json.RawMessage
		Name, Type string
		TTL        uint32
		Records    []struct {
			Content  string
			Disabled bool
		}
	}
}
type option4 struct {
	Name, Data, Space string
	Code              int
	Format            *bool `json:"csv-format"`
	// Classes limits the option to some clients, from Kea 3 on.
	Classes []string `json:"client-classes"`
	// Never keeps the option from every client, whatever another level says.
	Never bool `json:"never-send"`
}
type relay4 struct {
	Addresses []string `json:"ip-addresses"`
	Legacy    string   `json:"ip-address"`
}

// hostRules decide whether Kea looks at the reservations of a subnet at all.
// Each level can set them, and the most specific one counts.
type hostRules struct {
	InSubnet *bool  `json:"reservations-in-subnet"`
	Mode     string `json:"reservation-mode"`
}

func (r hostRules) over(use bool) bool {
	if r.InSubnet != nil {
		return *r.InSubnet
	}
	if r.Mode != "" {
		return r.Mode == "all" || r.Mode == "out-of-pool"
	}
	return use
}

// guards are the classes that a subnet or shared network is kept for. Kea 3 has
// a list in place of the single name. A client needs one of them.
type guards struct {
	One  string   `json:"client-class"`
	Many []string `json:"client-classes"`
}

func (g guards) names() []string {
	if g.One != "" {
		return []string{g.One}
	}
	return g.Many
}

// timers4 are the lease times in seconds. The most specific level that sets one
// decides.
type timers4 struct {
	Lifetime int `json:"valid-lifetime"`
	Renew    int `json:"renew-timer"`
	Rebind   int `json:"rebind-timer"`
}

// class4 keeps the names of the keys that zonectl does not know.
type class4 struct {
	Name    string
	Options []option4 `json:"option-data"`
	Other   []string  `json:"-"`
}

func (c *class4) UnmarshalJSON(b []byte) error {
	type plain class4
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, (*plain)(c)); err != nil {
		return err
	}
	if err := json.Unmarshal(b, &keys); err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		switch k {
		case "name", "test", "option-data", "option-def", "only-if-required", "only-in-additional-list", "template-test", "next-server", "server-hostname", "boot-file-name", "user-context", "comment":
		default:
			c.Other = append(c.Other, k)
		}
	}
	return nil
}

type network4 struct {
	hostRules
	guards
	timers4
	Name    string
	Options []option4 `json:"option-data"`
	Relay   relay4
	Subnets []subnet4 `json:"subnet4"`
}
type subnet4 struct {
	hostRules
	guards
	timers4
	Options      []option4 `json:"option-data"`
	Relay        relay4
	ID           int
	Subnet       string
	Pools        []struct{ Pool string }
	Reservations []struct {
		IP       string `json:"ip-address"`
		MAC      string `json:"hw-address"`
		Hostname string
		// DHCPv6 only
		DUID     string   `json:"duid"`
		IPs      []string `json:"ip-addresses"`
		Prefixes []string `json:"prefixes"`
	}
	Delegated []struct {
		Prefix string
		Length int `json:"prefix-len"`
	} `json:"pd-pools"`
}

// Config4 is the part of a Kea configuration that zonectl understands. The
// DHCPv6 sections have the same shape under other names.
type Config4 struct {
	Dhcp4 struct {
		DDNS struct {
			Enabled *bool `json:"enable-updates"`
		} `json:"dhcp-ddns"`
		Hooks []hook4 `json:"hooks-libraries"`
		hostRules
		timers4
		Identifiers []string   `json:"host-reservation-identifiers"`
		Classes     []class4   `json:"client-classes"`
		Subnets     []subnet4  `json:"subnet4"`
		Shared      []network4 `json:"shared-networks"`
		Options     []option4  `json:"option-data"`
		Global      []any      `json:"reservations"`
		HostsDB     any        `json:"hosts-database"`
		HostsDBs    []any      `json:"hosts-databases"`
		Control     struct {
			Databases []any `json:"config-databases"`
		} `json:"config-control"`
	}
}
type LeaseList struct {
	Leases []struct {
		IP       string `json:"ip-address"`
		MAC      string `json:"hw-address"`
		CLTT     int64
		Lifetime int64 `json:"valid-lft"`
		State    int
		ID       int `json:"subnet-id"`
		// DHCPv6 only
		DUID, Type string
	}
}

func (c Config) Validate() error {
	if err := c.Scope.Validate(); err != nil {
		return err
	}
	if c.RecordTTL != 0 && (c.RecordTTL < 10 || c.RecordTTL > 86400) {
		return errors.New("RecordTTL must be between 10 and 86400 seconds")
	}
	// A Windows server can own either role or both. Each other role needs its own
	// source.
	socket := strings.HasPrefix(c.Socket, "/")
	if c.Windows != nil {
		if e := c.Windows.validate(c.Scope); e != nil {
			return e
		}
		if c.Windows.DHCP {
			if c.Socket != "" || c.PeerSocket != "" {
				return errors.New("a site with Windows DHCP has no Kea socket")
			}
			socket = true
		}
	}
	if c.PeerSocket != "" && (!strings.HasPrefix(c.PeerSocket, "/") || c.PeerSocket == c.Socket) {
		return errors.New("use a separate absolute peer socket")
	}
	if c.Windows != nil && c.Windows.DNS {
		if c.Cloud != nil || c.BIND != nil || c.API != "" || c.KeyFile != "" || c.Secondary != "" || !socket {
			return errors.New("a site with Windows DNS has no PowerDNS, BIND, cloud or secondary settings. Without Windows DHCP it needs an absolute Kea socket")
		}
	} else if c.Cloud != nil {
		if c.BIND != nil || c.API != "" || c.KeyFile != "" || c.Secondary != "" || !socket {
			return errors.New("a cloud DNS site uses only its cloud account, an absolute Kea socket and no PowerDNS, BIND or secondary settings")
		}
		if e := c.Cloud.validate(); e != nil {
			return e
		}
	} else if c.BIND != nil {
		if c.API != "" || c.KeyFile != "" || c.Secondary != "" || !socket {
			return errors.New("a BIND 9 site uses only the transfer key, an absolute Kea socket and no PowerDNS or secondary settings")
		}
		if e := c.BIND.validate(); e != nil {
			return e
		}
	} else if api, e := netip.ParseAddrPort(c.API); e != nil || api.Port() == 0 || !api.Addr().IsLoopback() || api.Addr().Zone() != "" || !socket || !strings.HasPrefix(c.KeyFile, "/") {
		return errors.New("expected loopback API, absolute Kea socket and secret file")
	}
	if c.Scope.V6() && (c.External != nil || c.NetBox != nil || len(c.Views) > 0) {
		return errors.New("address plan imports and view checks cover IPv4 sites only")
	}
	if c.External != nil {
		if c.NetBox != nil {
			return errors.New("one site has one address plan owner")
		}
		if e := c.External.validate(); e != nil {
			return e
		}
	}
	if c.NetBox != nil {
		if e := c.NetBox.validate(); e != nil {
			return e
		}
	}
	if c.Policy != "" {
		if name, e := ddi.Host(c.Policy); e != nil || name != c.Policy || name == c.Scope.Zone || name == c.Scope.Reverse || dns.IsSubDomain(name, c.Scope.Zone) {
			return errors.New("Policy is the full name of a zone of its own, such as policy.example.com.")
		}
		if c.Cloud != nil || c.Windows != nil && c.Windows.DNS {
			return errors.New("a response policy zone needs PowerDNS or BIND 9")
		}
	}
	if c.Access != nil {
		if e := c.Access.validate(); e != nil {
			return e
		}
	}
	if e := c.validateZones(); e != nil {
		return e
	}
	observers := []string{c.Authority, c.Resolver}
	if c.Secondary != "" {
		observers = append(observers, c.Secondary)
	}
	if e := endpoints(observers...); e != nil {
		return e
	}
	return c.validateViews()
}

// Secrets lists every configured credential file.
func (c Config) Secrets() []string {
	out := []string{c.KeyFile}
	if c.BIND != nil {
		out = append(out, c.BIND.KeyFile)
	}
	if c.Windows != nil {
		out = append(out, c.Windows.KeyFile)
	}
	if c.NetBox != nil {
		out = append(out, c.NetBox.TokenFile)
	}
	if c.External != nil {
		out = append(out, c.External.CredentialFile)
	}
	if c.Cloud != nil {
		out = append(out, c.Cloud.CredentialFile)
	}
	if c.Access != nil {
		out = append(out, c.Access.KeyFile)
	}
	return out
}

// holds tells whether this site reads and writes a zone.
func (c Config) holds(zone string) bool {
	return zone == c.Scope.Zone || zone == c.Scope.Reverse || c.Policy != "" && zone == c.Policy || c.more(zone) != nil
}

func endpoints(observers ...string) error {
	seen := map[netip.AddrPort]bool{}
	for _, addr := range observers {
		a, e := netip.ParseAddrPort(addr)
		a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
		if e != nil || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().IsUnspecified() || a.Addr().IsMulticast() || seen[a] {
			return errors.New("need distinct literal observer addresses and nonzero ports")
		}
		seen[a] = true
	}
	return nil
}
func (c Config) power(ctx context.Context, method, zone string, body []byte) ([]byte, error) {
	return c.powerAt(ctx, method, zone, "", body)
}

// powerAt calls one operation of a zone, such as /cryptokeys.
func (c Config) powerAt(ctx context.Context, method, zone, below string, body []byte) ([]byte, error) {
	if !c.holds(zone) {
		return nil, errors.New("outside zone")
	}
	key, err := secret.Read(c.KeyFile)
	if err != nil || len(bytes.TrimSpace(key)) == 0 {
		return nil, secret.Reason(err, "missing API key")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.API+"/api/v1/servers/localhost"+zonePath(zone)+below, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", strings.TrimSpace(string(key)))
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: maxReplyTime, Transport: &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 5 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("PowerDNS unavailable")
	}
	defer resp.Body.Close()
	if method != http.MethodGet && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnprocessableEntity) {
		// PowerDNS checks a whole request before it stores anything of it.
		var why struct{ Error string }
		json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&why)
		return nil, Refusal{Reason: "PowerDNS answered: " + shorten(cmp.Or(why.Error, "invalid request"))}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("PowerDNS HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxServerReply+1))
	if err != nil {
		return nil, errors.New("incomplete PowerDNS reply")
	}
	if len(raw) > maxServerReply {
		return nil, errors.New("the PowerDNS reply is larger than zonectl accepts")
	}
	return raw, nil
}

// DNSSystem names the authoritative zone source shown with each observation.
func (c Config) DNSSystem() string {
	if c.Windows != nil && c.Windows.DNS {
		return ddi.WindowsDNS
	}
	if c.BIND != nil {
		return ddi.BIND9
	}
	if c.Cloud != nil {
		return c.Cloud.system()
	}
	return ddi.PowerDNS
}
func (c Config) ReadZone(ctx context.Context, zone string) ([]ddi.Record, error) {
	if c.Windows != nil && c.Windows.DNS {
		if zone != c.Scope.Zone && zone != c.Scope.Reverse {
			return nil, errors.New("outside zone")
		}
		r, err := c.Windows.read(ctx, c.Scope, []string{zone}, false)
		if err != nil {
			return nil, err
		}
		return r.Zones[0].records(zone)
	}
	if c.BIND != nil {
		if !c.holds(zone) {
			return nil, errors.New("outside zone")
		}
		r, _, err := c.BIND.transfer(ctx, zone)
		return r, err
	}
	if c.Cloud != nil {
		account, z, err := c.cloudZone(zone)
		if err != nil {
			return nil, err
		}
		return account.read(ctx, z)
	}
	data, err := c.power(ctx, http.MethodGet, zone, nil)
	if err != nil {
		return nil, err
	}
	var z Zone
	if json.Unmarshal(data, &z) != nil || z.Name != zone || len(z.RRSets) == 0 {
		return nil, errors.New("invalid zone response")
	}
	var out []ddi.Record
	soa := false
	for _, set := range z.RRSets {
		name := strings.ToLower(set.Name)
		if !dns.IsSubDomain(zone, name) {
			return nil, errors.New("out-of-zone record")
		}
		r := ddi.Record{HasComments: len(set.Comments) > 0, Name: name, Zone: zone, Type: set.Type, TTL: set.TTL, ManagedType: managedType(set.Type)}
		for _, v := range set.Records {
			value := v.Content
			value = plainValue(set.Type, value)
			if v.Disabled {
				r.Disabled = append(r.Disabled, value)
			} else {
				r.Values = append(r.Values, value)
			}
		}
		if set.Type == "SOA" && name == zone && len(r.Values) == 1 {
			soa = true
		}
		out = append(out, r)
	}
	if !soa {
		return nil, errors.New("incomplete zone, no active SOA")
	}
	return out, nil
}

// managedType tells which record types belong to devices.
func managedType(typ string) bool { return typ == "A" || typ == "AAAA" || typ == "PTR" }

// plainValue writes a value in one form, so equal values compare equal.
func plainValue(typ, value string) string {
	switch typ {
	case "PTR":
		return strings.ToLower(value)
	case "AAAA":
		if ip, err := netip.ParseAddr(value); err == nil {
			return ip.String()
		}
	}
	return value
}

// A large subnet or zone gives a long answer. A silent server is given up soon,
// and one that keeps sending may take longer.
const maxServerReply = 64 << 20

var (
	keaPause     = 4 * time.Second
	maxReplyTime = 15 * time.Second
)

// patient reads until the server pauses too long, sends too much or takes too
// long altogether.
type patient struct {
	conn net.Conn
	end  time.Time
	size int
}

func (p *patient) Read(b []byte) (int, error) {
	if p.size > maxServerReply {
		return 0, io.ErrUnexpectedEOF
	}
	next := time.Now().Add(keaPause)
	if next.After(p.end) {
		next = p.end
	}
	p.conn.SetReadDeadline(next)
	n, err := p.conn.Read(b)
	p.size += n
	return n, err
}

func (c Config) kea(ctx context.Context, cmd string, args any, out any) error {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return errors.New("Kea socket unavailable")
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(keaPause))
	msg := map[string]any{"command": cmd}
	if args != nil {
		msg["arguments"] = args
	}
	if err = json.NewEncoder(conn).Encode(msg); err != nil {
		return errors.New("Kea send failed")
	}
	var result struct {
		Result    *int
		Text      string
		Arguments json.RawMessage
	}
	reply := &patient{conn: conn, end: time.Now().Add(maxReplyTime)}
	if err = json.NewDecoder(reply).Decode(&result); reply.size > maxServerReply {
		return errors.New("the Kea reply is larger than zonectl accepts")
	}
	if err != nil || result.Result == nil {
		return errors.New("incomplete Kea reply")
	}
	if *result.Result != 0 && !((cmd == "lease4-get-all" || cmd == "lease6-get-all") && *result.Result == 3) {
		return fmt.Errorf("Kea refused %s: %s", cmd, shorten(cmp.Or(place.ReplaceAllString(result.Text, ""), fmt.Sprintf("result %d", *result.Result))))
	}
	if out != nil && json.Unmarshal(result.Arguments, out) != nil {
		return errors.New("missing Kea arguments")
	}
	return nil
}

// place is where Kea found a mistake in a command that no person has seen.
var place = regexp.MustCompile(` ?\(?<wire>:\d+:\d+\)?`)

// sections names the parts of a Kea configuration for one address family.
type sections struct{ root, subnets, leases string }

func keaSections(s ddi.Scope) sections {
	if s.V6() {
		return sections{"Dhcp6", "subnet6", "lease6-get-all"}
	}
	return sections{"Dhcp4", "subnet4", "lease4-get-all"}
}

// understand reads the known parts. DHCPv6 names are mapped to their DHCPv4
// counterparts, and the original is left as it is.
func (n sections) understand(raw map[string]any) (conf Config4, err error) {
	view := raw
	if n.root != "Dhcp4" {
		cfg, _ := raw[n.root].(map[string]any)
		cfg = maps.Clone(cfg)
		if cfg == nil {
			return conf, errors.New("this Kea server does not serve the address family of this site")
		}
		cfg["subnet4"] = cfg[n.subnets]
		if networks, ok := cfg["shared-networks"].([]any); ok {
			list := []any{}
			for _, x := range networks {
				m, ok := x.(map[string]any)
				if !ok {
					return conf, errors.New("malformed Kea configuration")
				}
				m = maps.Clone(m)
				m["subnet4"] = m[n.subnets]
				list = append(list, m)
			}
			cfg["shared-networks"] = list
		}
		view = map[string]any{"Dhcp4": cfg}
	}
	data, err := json.Marshal(view)
	if err != nil || json.Unmarshal(data, &conf) != nil {
		return conf, errors.New("malformed Kea configuration")
	}
	return conf, nil
}

// plainIdentifier writes a MAC address or DUID from Kea as zonectl writes it, so
// that one device always compares equal. Kea also takes bytes of one digit,
// hyphens, and digits without any separator.
func plainIdentifier(text string) string {
	text = strings.ToLower(strings.TrimSpace(text))
	parts := strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '-' || r == ' ' })
	if digits := strings.TrimPrefix(text, "0x"); len(parts) == 1 && len(digits)%2 == 0 {
		parts = nil
		for part := range slices.Chunk([]byte(digits), 2) {
			parts = append(parts, string(part))
		}
	}
	for i, part := range parts {
		if len(part) == 1 {
			part = "0" + part
		}
		if len(part) != 2 || strings.Trim(part, "0123456789abcdef") != "" {
			return text
		}
		parts[i] = part
	}
	return strings.Join(parts, ":")
}

// reservations lists the addresses that one entry reserves. A DHCPv6 entry can
// hold several addresses and prefixes. Each is listed, so none looks free and
// only an entry with exactly our address counts as ours.
func (sub subnet4) reservations(v6 bool, at int) []ddi.Assignment {
	r := sub.Reservations[at]
	if !v6 {
		// Kea can also reserve by client ID, circuit ID or flexible ID, and an
		// entry can set options only. Its address is taken all the same.
		a := ddi.Assignment{Address: r.IP, Device: plainIdentifier(r.MAC), Name: r.Hostname}
		if a.Device == "" {
			a.Device = ddi.OtherIdentifier
		}
		if a.Address == "" {
			a.Address = ddi.NoAddress
		}
		return []ddi.Assignment{a}
	}
	device := plainIdentifier(r.DUID)
	if device == "" {
		device = ddi.OtherIdentifier
		if r.MAC != "" {
			device = "MAC " + plainIdentifier(r.MAC)
		}
	}
	var out []ddi.Assignment
	for _, value := range append(slices.Clone(r.IPs), r.Prefixes...) {
		if ip, err := netip.ParseAddr(value); err == nil {
			value = ip.String()
		}
		out = append(out, ddi.Assignment{Address: value, Device: device, Name: r.Hostname})
	}
	if len(out) == 0 {
		out = append(out, ddi.Assignment{Address: ddi.NoAddress, Device: device, Name: r.Hostname})
	}
	return out
}

func (c Config) Network(ctx context.Context) (ddi.DHCP, error) {
	var raw map[string]any
	if err := c.kea(ctx, "config-get", nil, &raw); err != nil {
		return ddi.DHCP{}, err
	}
	return c.network(ctx, raw)
}

// network understands a whole configuration. It takes the reservations out of raw.
func (c Config) network(ctx context.Context, raw map[string]any) (ddi.DHCP, error) {
	var d ddi.DHCP
	conf, err := keaSections(c.Scope).understand(raw)
	if err != nil {
		return d, err
	}
	subMap, res, err := configParts(raw, c.Scope)
	if err != nil {
		return d, err
	}
	d.ConfigDigest = ddi.Fingerprint(raw)
	digests := []string{}
	for _, v := range res {
		digests = append(digests, ddi.Fingerprint(v))
	}
	d.Unread = unread(subMap, res)
	delete(subMap, "reservations")
	d.SettingsDigest = ddi.Fingerprint(siteView(raw, c.Scope))
	if len(conf.Dhcp4.Global) != 0 {
		return d, errors.New("Kea global reservations are not supported")
	}
	own := func(x subnet4) bool { return x.ID == c.Scope.SubnetID && x.Subnet == c.Scope.Prefix }
	list, in := conf.Dhcp4.Subnets, network4{}
	at := slices.IndexFunc(list, own)
	for _, n := range conf.Dhcp4.Shared {
		if at >= 0 {
			break
		}
		if at = slices.IndexFunc(n.Subnets, own); at >= 0 {
			list, in = n.Subnets, n
		}
	}
	if at < 0 {
		return d, errors.New("Kea scope mismatch")
	}
	sub := list[at]
	if in.Name != "" {
		d.Shared = in.Name
		// A device with reservations in two of these subnets gets either address.
		for i, x := range list {
			if i == at {
				continue
			}
			for n := range x.Reservations {
				d.Nearby = append(d.Nearby, x.reservations(c.Scope.V6(), n)...)
			}
		}
	}
	if err := conf.updatePolicy(&d); err != nil {
		return ddi.DHCP{}, err
	}
	d.Prefix = sub.Subnet
	for _, level := range []timers4{sub.timers4, in.timers4, conf.Dhcp4.timers4} {
		d.Lifetime, d.Renew, d.Rebind = cmp.Or(d.Lifetime, level.Lifetime), cmp.Or(d.Renew, level.Renew), cmp.Or(d.Rebind, level.Rebind)
	}
	for _, o := range slices.Concat(conf.Dhcp4.Options, in.Options, sub.Options) {
		if o.shown() && len(o.Classes) == 0 || o.Never {
			continue
		}
		name := cmp.Or(o.Name, fmt.Sprintf("number %d", o.Code))
		if o.Space != "" && o.Space != "dhcp4" && o.Space != "dhcp6" {
			name += " of " + o.Space
		}
		if len(o.Classes) > 0 {
			name += " for class " + strings.Join(o.Classes, " or ")
		}
		if text := "option " + name; !slices.Contains(d.Unread, text) {
			d.Unread = append(d.Unread, text)
		}
	}
	status, err := c.haStatus(ctx, conf.Dhcp4.Hooks)
	if err != nil {
		return ddi.DHCP{}, err
	}
	d.HA = status
	if err := conf.policy(in, sub, &d); err != nil {
		return ddi.DHCP{}, err
	}
	if masked(raw) {
		d.Restricts = append(d.Restricts, "Kea hides a password in its configuration, so zonectl cannot write it back")
	}
	if sub.Pools != nil {
		d.Pools = []string{} // Kea reports that this subnet has no pool.
	}
	for _, p := range sub.Pools {
		d.Pools = append(d.Pools, p.Pool)
	}
	// A delegated prefix inside the subnet is no place for a device.
	for _, p := range sub.Delegated {
		ip, err := netip.ParseAddr(p.Prefix)
		if err != nil {
			return ddi.DHCP{}, errors.New("malformed Kea configuration")
		}
		if x := netip.PrefixFrom(ip, p.Length); x.IsValid() && x.Overlaps(netip.MustParsePrefix(c.Scope.Prefix)) {
			d.Pools = append(d.Pools, x.String())
			d.Delegated = append(d.Delegated, x.String())
		}
	}
	if len(digests) != len(sub.Reservations) {
		return ddi.DHCP{}, errors.New("malformed Kea configuration")
	}
	for i := range sub.Reservations {
		for _, a := range sub.reservations(c.Scope.V6(), i) {
			d.Reservations = append(d.Reservations, a)
			d.ReservationDigests = append(d.ReservationDigests, digests[i])
		}
	}
	return d, nil
}

// The sender switch and per-subnet sending preferences are independent.
// Even a single enabled subnet can share these zones with the static writer.
func (conf Config4) updatePolicy(d *ddi.DHCP) error {
	if conf.Dhcp4.DDNS.Enabled == nil {
		return errors.New("Kea did not report its dynamic DNS update policy")
	}
	d.DDNS = *conf.Dhcp4.DDNS.Enabled
	return nil
}

// shown tells whether an option belongs to the documented subset, and whether
// its text means the same elsewhere. Another space can hold an option of the
// same name, and raw bytes are no text.
func (o option4) shown() bool {
	if o.Space != "" && o.Space != "dhcp4" && o.Space != "dhcp6" || o.Format != nil && !*o.Format {
		return false
	}
	switch o.Name {
	case "domain-name", "domain-name-servers", "routers", "ntp-servers", "dns-servers", "domain-search", "dhcp-server-identifier":
		return true
	}
	return false
}

// options4 surfaces only that subset. Classification expressions can contain
// client identifiers and are covered by the settings digest.
func options4(opts []option4) map[string]string {
	out := map[string]string{}
	for _, opt := range opts {
		if len(opt.Classes) == 0 && opt.shown() { // Otherwise not every client gets it.
			out[opt.Name] = opt.Data
		}
	}
	return out
}

// unread names what a subnet and its reservations hold besides the parts that
// zonectl shows. Kea lists many settings that are empty.
func unread(sub map[string]any, reservations []any) (out []string) {
	empty := func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == "" || x == "0.0.0.0" || x == "::"
		case []any:
			return len(x) == 0
		case map[string]any:
			return len(x) == 0
		}
		return v == nil
	}
	extra := func(v any, known ...string) string {
		m, _ := v.(map[string]any)
		var names []string
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if !slices.Contains(known, k) && !empty(m[k]) {
				names = append(names, k)
			}
		}
		return strings.Join(names, ", ")
	}
	for _, k := range []string{"next-server", "server-hostname", "boot-file-name", "interface", "interface-id", "user-context", "comment"} {
		if !empty(sub[k]) {
			out = append(out, "subnet setting "+k)
		}
	}
	pools, _ := sub["pools"].([]any)
	for _, p := range pools {
		if names := extra(p, "pool"); names != "" {
			out = append(out, fmt.Sprintf("pool %v: %s", p.(map[string]any)["pool"], names))
		}
	}
	left := 0
	for _, r := range reservations {
		names := extra(r, "ip-address", "ip-addresses", "hw-address", "duid", "hostname")
		if names == "" {
			continue
		}
		if left++; left > 100 {
			continue
		}
		m := r.(map[string]any)
		at := m["ip-address"]
		if list, ok := m["ip-addresses"].([]any); ok && len(list) > 0 {
			at = list[0]
		}
		if at == nil {
			at = "without an address"
		}
		out = append(out, fmt.Sprintf("reservation %v: %s", at, names))
	}
	if left > 100 {
		out = append(out, fmt.Sprintf("%d more reservations with other settings", left-100))
	}
	return out
}
func (conf Config4) policy(in network4, sub subnet4, d *ddi.DHCP) error {
	// An option of the subnet replaces that of its shared network, which
	// replaces the global one.
	levels := [][]option4{conf.Dhcp4.Options, in.Options, sub.Options}
	d.Options = map[string]string{}
	for _, list := range levels {
		maps.Copy(d.Options, options4(list))
	}
	for _, o := range slices.Concat(levels...) {
		if o.Never {
			delete(d.Options, o.Name)
		}
	}
	// Kea uses the relays of the shared network only if the subnet has none.
	relay := sub.Relay
	if len(relay.Addresses) == 0 && relay.Legacy == "" {
		relay = in.Relay
	}
	if relay.Legacy != "" {
		return errors.New("unsupported legacy relay configuration")
	}
	seen := map[string]bool{}
	for _, r := range relay.Addresses {
		ip, err := netip.ParseAddr(r)
		if err != nil || ip.Is4In6() || !ip.IsGlobalUnicast() || seen[r] {
			return errors.New("invalid or duplicate DHCP relay")
		}
		seen[r] = true
		d.Relays = append(d.Relays, r)
	}
	classes := map[string]bool{}
	for _, class := range conf.Dhcp4.Classes {
		if strings.TrimSpace(class.Name) == "" || classes[class.Name] {
			return errors.New("invalid or duplicate client class")
		}
		classes[class.Name] = true
		d.Classes = append(d.Classes, ddi.ClientClass{Name: class.Name, Options: options4(class.Options)})
	}
	d.Restricts = conf.restricts(in, sub)
	return nil
}

// restricts lists every setting that can keep Kea from serving a reserved
// device as planned. A class that only adds other options is no obstacle.
func (conf Config4) restricts(in network4, sub subnet4) (out []string) {
	if !sub.over(in.over(conf.Dhcp4.over(true))) {
		out = append(out, "Kea ignores the reservations of this subnet")
	}
	elsewhere := conf.Dhcp4.HostsDB != nil || len(conf.Dhcp4.HostsDBs) > 0 || len(conf.Dhcp4.Control.Databases) > 0
	for _, h := range conf.Dhcp4.Hooks {
		elsewhere = elsewhere || strings.Contains(h.Library, "libdhcp_radius")
	}
	if elsewhere {
		out = append(out, "Kea can hold reservations or settings outside its configuration, in a database or a RADIUS server, and zonectl cannot see them")
	}
	id := "hw-address"
	if strings.Contains(sub.Subnet, ":") {
		id = "duid"
	}
	if list := conf.Dhcp4.Identifiers; len(list) > 0 && !slices.Contains(list, id) {
		out = append(out, "Kea does not look up reservations by "+id)
	}
	for _, names := range [][]string{sub.names(), in.names()} {
		if len(names) > 0 {
			out = append(out, "Kea serves this subnet only to clients of class "+strings.Join(names, " or "))
		}
	}
	for _, list := range [][]option4{conf.Dhcp4.Options, in.Options, sub.Options} {
		for _, o := range list {
			switch o.Name {
			case "domain-name", "domain-name-servers", "dns-servers", "domain-search":
				if len(o.Classes) > 0 {
					out = append(out, "Kea sends "+o.Name+" only to clients of class "+strings.Join(o.Classes, " or "))
				}
			}
		}
	}
	// Options of the subnet win over those of a class. Options from any other
	// level may not.
	own := options4(sub.Options)
	for _, class := range conf.Dhcp4.Classes {
		switch class.Name {
		case "DROP":
			out = append(out, "Kea drops the clients of class DROP")
		case "REJECT": // from Kea 3.2 on
			out = append(out, "Kea turns the clients of class REJECT away")
		}
		for _, k := range class.Other {
			out = append(out, "Class "+class.Name+" sets "+k)
		}
		for _, o := range class.Options {
			switch o.Name {
			case "":
				out = append(out, "Class "+class.Name+" sets an option without a name")
			case "domain-name", "domain-name-servers", "dns-servers", "domain-search":
				if own[o.Name] == "" || o.Never {
					out = append(out, "Class "+class.Name+" can replace "+o.Name)
				}
			}
		}
	}
	return out
}

func (c Config) Leases(ctx context.Context) ([]ddi.Lease, error) {
	var result LeaseList
	if err := c.kea(ctx, keaSections(c.Scope).leases, map[string]any{"subnets": []int{c.Scope.SubnetID}}, &result); err != nil {
		return nil, err
	}
	if result.Leases == nil {
		return nil, errors.New("incomplete lease coverage")
	}
	leases := []ddi.Lease{}
	for _, l := range result.Leases {
		if c.Scope.V6() && l.Type == "IA_PD" {
			continue // A delegated prefix is not an address in this subnet.
		}
		ip, e := netip.ParseAddr(l.IP)
		// A lifetime of 0 is right. From 2.4 on, Kea keeps the lease of a device
		// that signed off, and ends it at once.
		if l.ID != c.Scope.SubnetID || e != nil || !netip.MustParsePrefix(c.Scope.Prefix).Contains(ip) || l.CLTT <= 0 || l.Lifetime < 0 {
			return nil, errors.New("unexpected lease")
		}
		device := plainIdentifier(l.MAC)
		if c.Scope.V6() {
			device = plainIdentifier(l.DUID)
		}
		leases = append(leases, ddi.Lease{Address: ip.String(), Device: device, Start: l.CLTT, End: l.CLTT + l.Lifetime, State: l.State})
	}
	return leases, nil
}
func (c Config) source(system string) ddi.Source {
	t := time.Now().UTC()
	return ddi.Source{System: system, Location: c.Scope.Site + "/" + c.Scope.View, Observed: t, Expires: t.Add(30 * time.Second)}
}
func (c Config) Lookup(ctx context.Context, authoritative bool, name string, typ uint16) ddi.Answer {
	addr, role := c.Resolver, "resolver"
	if authoritative {
		addr, role = c.Authority, "authority"
	}
	a := ddi.Answer{Server: role + " " + addr, Name: name, Type: dns.TypeToString[typ], Source: c.source(role)}
	m := new(dns.Msg).SetQuestion(name, typ)
	m.RecursionDesired = !authoritative
	client := dns.Client{Timeout: 2 * time.Second}
	// Ask the BIND authority with the view key so its answer comes from the
	// same view as the transfer. The resolver is asked as an ordinary client.
	signed := authoritative && c.BIND != nil
	sign := func() {}
	if signed {
		key, err := c.BIND.readKey()
		if err != nil {
			a.Source.Problem = "Missing TSIG key"
			return a
		}
		// Sending removes the signature record, so sign again before a retry.
		sign = func() { m.SetTsig(key.name, key.algorithm, 300, time.Now().Unix()) }
		client.TsigSecret = map[string]string{key.name: key.secret}
	}
	sign()
	r, err := exchange(ctx, client, m, addr)
	if err == nil && r.Truncated {
		client.Net = "tcp"
		sign()
		r, err = exchange(ctx, client, m, addr)
	}
	if err == nil && signed && r.IsTsig() == nil {
		a.Source.Problem = "Unsigned authority response"
		return a
	}
	if err != nil || r.Truncated || !r.Response || len(r.Question) != 1 || r.Question[0] != m.Question[0] || (authoritative && !r.Authoritative) || (!authoritative && !r.RecursionAvailable) || (r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError) {
		a.Source.Problem = "No usable DNS response"
		return a
	}
	a.Status = dns.RcodeToString[r.Rcode]
	for _, rr := range r.Answer {
		if !strings.EqualFold(rr.Header().Name, name) {
			continue
		}
		if len(a.Values) == 0 || rr.Header().Ttl < a.TTL {
			a.TTL = rr.Header().Ttl
		}
		switch v := rr.(type) {
		case *dns.A:
			a.Values = append(a.Values, v.A.String())
		case *dns.AAAA:
			a.Values = append(a.Values, v.AAAA.String())
		case *dns.PTR:
			a.Values = append(a.Values, strings.ToLower(v.Ptr))
		case *dns.CNAME:
			a.Values = append(a.Values, "CNAME "+v.Target)
		case *dns.TXT:
			a.Values = append(a.Values, strings.Join(v.Txt, ""))
		}
	}
	if len(a.Values) == 0 {
		a.NegativeTTL = negativeTTL(name, r)
		if a.NegativeTTL == nil {
			a.Source.Problem = "Missing SOA for negative answer"
		}
	}
	return a
}

// RFC 2308 section 5 bounds negative caching by both the SOA TTL and MINIMUM.
func negativeTTL(name string, response *dns.Msg) *uint32 {
	var out *uint32
	for _, r := range response.Ns {
		soa, ok := r.(*dns.SOA)
		if !ok || soa.Hdr.Class != dns.ClassINET || !dns.IsSubDomain(soa.Hdr.Name, name) {
			continue
		}
		if out != nil {
			return nil
		}
		ttl := min(soa.Hdr.Ttl, soa.Minttl)
		out = &ttl
	}
	return out
}

// lookups runs many DNS queries, a few at a time, and keeps their order.
const lookups = 16

func parallel(n int, do func(i int) ddi.Answer) []ddi.Answer {
	out := make([]ddi.Answer, n)
	slots := make(chan struct{}, lookups)
	var running sync.WaitGroup
	for i := range n {
		slots <- struct{}{}
		running.Go(func() {
			defer func() { <-slots }()
			out[i] = do(i)
		})
	}
	running.Wait()
	return out
}

// Collect reads every source and looks up every planned device.
func (c Config) Collect(ctx context.Context, plan []ddi.Assignment) ddi.Snapshot {
	return c.collect(ctx, plan, plan)
}

// CollectServices reads every source, which is all that a change depends on. It
// looks up one planned device, so a large plan does not use up the time in which
// the sources count as current.
func (c Config) CollectServices(ctx context.Context, plan []ddi.Assignment) ddi.Snapshot {
	return c.collect(ctx, plan, plan[:min(len(plan), 1)])
}

func (c Config) collect(ctx context.Context, plan, asked []ddi.Assignment) ddi.Snapshot {
	s := ddi.Snapshot{Scope: c.Scope, Plan: plan, RecordTTL: c.RecordTTL}
	if len(asked) < len(plan) {
		s.Sampled = len(asked)
	}
	if c.BIND != nil {
		s.DNS = ddi.BIND9
		s.ZoneUpdates = c.BIND.managed
	}
	if c.Cloud != nil {
		s.DNS, s.ZoneUpdates = c.Cloud.system(), c.Cloud.managed
	}
	var win windowsView
	if c.Windows != nil {
		win = c.windows(ctx)
		if c.Windows.DNS {
			s.DNS = ddi.WindowsDNS
		}
		if c.Windows.DHCP {
			s.DHCPServer = ddi.WindowsDHCP
		}
	}
	read := func(system string, f func() error) {
		src := c.source(system)
		if s.DNS == ddi.WindowsDNS && strings.HasPrefix(system, s.DNS+" ") || s.DHCPServer != "" && strings.HasPrefix(system, s.DHCPServer+" ") {
			src.Observed, src.Expires = win.src.Observed, win.src.Expires
		}
		if err := f(); err != nil {
			src.Problem = err.Error()
		}
		s.Sources = append(s.Sources, src)
	}
	for _, z := range []string{c.Scope.Zone, c.Scope.Reverse} {
		if s.DNS == ddi.WindowsDNS {
			read(s.DNS+" "+z, func() error { r, e := win.zone(z); s.Records = append(s.Records, r...); return e })
			continue
		}
		read(c.DNSSystem()+" "+z, func() error { r, e := c.ReadZone(ctx, z); s.Records = append(s.Records, r...); return e })
	}
	if s.DHCPServer != "" {
		read(s.DHCPServer+" subnet", func() error { n, e := win.network(c.Scope); s.Network = n; return e })
		read(s.DHCPServer+" leases", func() error { leases, e := win.leases(c.Scope); s.Network.Leases = leases; return e })
	} else {
		read("Kea subnet", func() error { n, e := c.Network(ctx); s.Network = n; return e })
		read("Kea leases", func() error { leases, e := c.Leases(ctx); s.Network.Leases = leases; return e })
	}
	if c.PeerSocket != "" {
		s.Peer = c.peer(ctx)
	}
	if len(asked) > 0 {
		s.Answers = parallel(4*len(asked), func(i int) ddi.Answer {
			a, authoritative := asked[i/4], i%4 < 2
			if i%2 == 0 {
				return c.Lookup(ctx, authoritative, a.Name, dns.StringToType[ddi.AddressType(a.Address)])
			}
			rev, _ := dns.ReverseAddr(a.Address)
			return c.Lookup(ctx, authoritative, rev, dns.TypePTR)
		})
	}
	if c.Secondary != "" {
		s.Replication = c.replica(ctx, s.Answers)
	}
	// Ask for the reverse name of an address that a planned device really uses.
	now := time.Now().Unix()
	for _, a := range asked {
		for _, l := range s.Network.Leases {
			if l.Device == a.Device && l.Address != a.Address && l.State == 0 && l.End > now {
				rev, _ := dns.ReverseAddr(l.Address)
				s.InUse = append(s.InUse, c.Lookup(ctx, true, rev, dns.TypePTR), c.Lookup(ctx, false, rev, dns.TypePTR))
			}
		}
	}
	return s
}
