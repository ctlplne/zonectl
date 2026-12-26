// SPDX-License-Identifier: BUSL-1.1

// Package stack writes the configuration of one new server that runs the DNS and
// DHCP services of a site: PowerDNS, its resolver and Kea from the packages of
// Debian 12, with zonectl beside them. It only writes text. The script in the
// result sets the server up.
package stack

import (
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"zonectl/internal/ddi"
	"zonectl/internal/provider"
)

//go:embed files
var scripts embed.FS

// Profile describes the server and the network that it serves.
type Profile struct {
	Tenant, Site string
	// Interface is the network card that faces the clients.
	Interface               string
	Address, Prefix, Router string
	// Zone holds the names of this site, and Reverse the names of its addresses.
	// Without Reverse, the zone that fits the prefix is used.
	Zone    string
	Reverse string `json:",omitempty"`
	// Public says that the parent zone on the internet points to this server. A
	// zone that exists only here cannot be proven to a validating resolver.
	Public bool `json:",omitempty"`
	// Pool is for devices that need no fixed address. Delegated is for those that
	// get one through zonectl.
	Pool, Delegated ddi.Range
	LeaseHours      int `json:",omitempty"`
	// Forwarders answer for all other names. Without any, the resolver asks the
	// servers of the internet itself.
	Forwarders []string `json:",omitempty"`
	// Networks may ask the resolver, beside the network of the site.
	Networks []string  `json:",omitempty"`
	IPv6     *Profile6 `json:",omitempty"`
}

// Profile6 adds DHCPv6 for the same clients.
type Profile6 struct {
	Address, Prefix string
	Reverse         string `json:",omitempty"`
	Pool, Delegated ddi.Range
	// Routers get prefixes of this length from this block.
	Delegation    string `json:",omitempty"`
	DelegatedBits int    `json:",omitempty"`
}

// File is one file of the server, with the owner that it needs there.
type File struct {
	Data        []byte
	Mode        string
	User, Group string
}

// Site is what zonectl needs to manage one subnet of the server.
type Site struct {
	Name      string
	Provider  provider.Config
	Grant     provider.Grant
	Delegated ddi.Range
}

var (
	word = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	card = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)
)

const (
	authority = "127.0.0.1:5300"
	api       = "127.0.0.1:8081"
	access    = "127.0.0.1:8082"
	subnet4   = 1
	subnet6   = 6
)

// Build returns the files of the server by their path, the sites for zonectl and
// the scripts. key protects the interfaces of PowerDNS and its resolver.
func Build(p Profile, key string) (files map[string]File, sites []Site, run map[string][]byte, err error) {
	if p.LeaseHours == 0 {
		p.LeaseHours = 8
	}
	if !word.MatchString(p.Tenant) || !word.MatchString(p.Site) || !card.MatchString(p.Interface) {
		return nil, nil, nil, errors.New("Tenant and Site take small letters, digits and hyphens, and Interface names one network card, such as eth0")
	}
	if p.LeaseHours < 1 || p.LeaseHours > 720 {
		return nil, nil, nil, errors.New("LeaseHours goes from 1 to 720")
	}
	four, err := newNet(p.Prefix, p.Address, p.Router, p.Reverse)
	if err != nil {
		return nil, nil, nil, err
	}
	nets := []network{four}
	sites = []Site{site(p, p.Site, four, subnet4, "/run/kea/kea4-ctrl-socket", "/var/lib/zonectl/kea4.lock", p.Delegated)}
	pools := [][]string{{p.Pool.First + " - " + p.Pool.Last}}
	if p.IPv6 != nil {
		six, err := newNet(p.IPv6.Prefix, p.IPv6.Address, "", p.IPv6.Reverse)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("IPv6: %w", err)
		}
		if err := p.IPv6.delegation(six.prefix); err != nil {
			return nil, nil, nil, err
		}
		nets = append(nets, six)
		sites = append(sites, site(p, p.Site+"-ipv6", six, subnet6, "/run/kea/kea6-ctrl-socket", "/var/lib/zonectl/kea6.lock", p.IPv6.Delegated))
		pools = append(pools, []string{p.IPv6.Pool.First + " - " + p.IPv6.Pool.Last})
	}
	for i, s := range sites {
		if err := s.Provider.Validate(); err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", s.Provider.Scope.Prefix, err)
		}
		n := nets[i]
		if _, _, err := (ddi.Range{First: n.own.String(), Last: n.own.String()}).Addresses(s.Provider.Scope, pools[i]); err != nil {
			return nil, nil, nil, fmt.Errorf("Pool must lie inside %s and leave out the address of this server", n.prefix)
		}
		lo, hi, err := s.Delegated.Addresses(s.Provider.Scope, pools[i])
		x, y, poolErr := ddi.PoolRange(pools[i][0])
		if poolErr != nil {
			return nil, nil, nil, poolErr
		}
		if err != nil {
			// Name the first shared address only for an otherwise valid range.
			if _, _, rangeErr := s.Delegated.Addresses(s.Provider.Scope, []string{}); rangeErr == nil && !hi.Less(x) && !y.Less(lo) {
				if x.Less(lo) {
					x = lo
				}
				return nil, nil, nil, fmt.Errorf("Delegated overlaps Pool at %s. Both ranges include their first and last addresses", x)
			}
			return nil, nil, nil, fmt.Errorf("Delegated must lie inside %s and outside Pool", n.prefix)
		}
		if !(n.own.Less(lo) || hi.Less(n.own)) {
			return nil, nil, nil, fmt.Errorf("the address of this server %s lies inside Delegated", n.own)
		}
		if n.router.IsValid() && !(n.router.Less(lo) || hi.Less(n.router)) {
			return nil, nil, nil, errors.New("the address of the router lies inside Delegated")
		}
		if n.router.IsValid() && !(n.router.Less(x) || y.Less(n.router)) {
			return nil, nil, nil, errors.New("the address of the router lies inside Pool")
		}
	}
	names, err := p.resolver(nets, key)
	if err != nil {
		return nil, nil, nil, err
	}
	// Both address families share the resolver, and one site looks after it.
	sites[0].Provider.Access = &provider.ResolverAPI{API: access, KeyFile: sites[0].Provider.KeyFile, Forwarding: true}
	files = map[string]File{
		"etc/powerdns/pdns.d/zonectl.conf":        {[]byte(powerdns(key)), "0640", "root", "pdns"},
		"etc/powerdns/recursor.d/00-zonectl.conf": {[]byte(names), "0640", "root", "pdns"},
		"etc/powerdns/zonectl.lua":                {[]byte(p.trust(nets)), "0644", "root", "root"},
		"etc/kea/kea-dhcp4.conf":                  {p.kea4(four), "0640", "_kea", "_kea"},
		"etc/zonectl/pdns.key":                    {[]byte(key + "\n"), "0640", "root", "zonectl_runtime"},
		"etc/zonectl/database":                    {[]byte("host=/var/run/postgresql user=zonectl_runtime dbname=zonectl\n"), "0600", "root", "root"},
		// The resolver stores what zonectl changes in this folder. Debian's unit
		// keeps it from writing anywhere below /etc.
		"etc/systemd/system/pdns-recursor.service.d/zonectl.conf": {[]byte("[Service]\nReadWritePaths=/etc/powerdns/recursor.d\n"), "0644", "root", "root"},
		// Kea keeps its socket for its own account. Its group may use it from now on,
		// and zonectl is the only other member of this group. Debian's unit does not
		// start Kea again after a crash.
		"etc/systemd/system/kea-dhcp4-server.service.d/zonectl.conf": {[]byte("[Service]\nUMask=0007\nRestart=on-failure\nRestartSec=1\n"), "0644", "root", "root"},
		"etc/systemd/system/zonectl.service.d/stack.conf":            {[]byte("[Unit]\nWants=pdns.service pdns-recursor.service kea-dhcp4-server.service\nAfter=pdns.service pdns-recursor.service kea-dhcp4-server.service\n\n[Service]\nSupplementaryGroups=_kea\n"), "0644", "root", "root"},
	}
	if p.IPv6 != nil {
		files["etc/kea/kea-dhcp6.conf"] = File{p.kea6(nets[1]), "0640", "_kea", "_kea"}
		files["etc/systemd/system/kea-dhcp6-server.service.d/zonectl.conf"] = files["etc/systemd/system/kea-dhcp4-server.service.d/zonectl.conf"]
	}
	run = map[string][]byte{"settings": []byte(p.settings(nets))}
	list, _ := scripts.ReadDir("files")
	for _, f := range list {
		run[f.Name()], _ = scripts.ReadFile(path.Join("files", f.Name()))
	}
	return files, sites, run, nil
}

// network is one subnet of the server.
type network struct {
	prefix      netip.Prefix
	own, router netip.Addr
	reverse     string
}

func newNet(prefix, own, router, reverse string) (n network, err error) {
	if n.prefix, err = netip.ParsePrefix(prefix); err != nil || n.prefix.Masked() != n.prefix {
		return n, errors.New("Prefix is a network such as 192.0.2.0/24")
	}
	if n.own, err = netip.ParseAddr(own); err != nil || !n.prefix.Contains(n.own) || n.own == n.prefix.Addr() {
		return n, fmt.Errorf("Address must be the address of this server inside %s", prefix)
	}
	if router != "" {
		if n.router, err = netip.ParseAddr(router); err != nil || !n.prefix.Contains(n.router) || n.router == n.own {
			return n, fmt.Errorf("Router must be another address inside %s", prefix)
		}
	}
	if n.reverse = reverse; reverse == "" {
		n.reverse = reverseZone(n.prefix)
	}
	return n, nil
}

// reverseZone returns the smallest zone that covers the whole prefix.
func reverseZone(p netip.Prefix) string {
	var labels []string
	if p.Addr().Is4() {
		for _, b := range p.Addr().AsSlice()[:p.Bits()/8] {
			labels = append(labels, strconv.Itoa(int(b)))
		}
		slices.Reverse(labels)
		return strings.Join(append(labels, "in-addr.arpa."), ".")
	}
	for _, d := range hex.EncodeToString(p.Addr().AsSlice())[:p.Bits()/4] {
		labels = append(labels, string(d))
	}
	slices.Reverse(labels)
	return strings.Join(append(labels, "ip6.arpa."), ".")
}

func (p Profile6) delegation(own netip.Prefix) error {
	if p.Delegation == "" && p.DelegatedBits == 0 {
		return nil
	}
	d, err := netip.ParsePrefix(p.Delegation)
	if err != nil || d.Masked() != d || !d.Addr().Is6() || p.DelegatedBits <= d.Bits() || p.DelegatedBits > 64 || d.Overlaps(own) {
		return errors.New("IPv6 Delegation is a block such as 2001:db8:7100::/48 outside the prefix of the site, and DelegatedBits is the length of the prefixes in it, up to 64")
	}
	return nil
}

func site(p Profile, name string, n network, id int, socket, lock string, delegated ddi.Range) Site {
	scope := ddi.Scope{Tenant: p.Tenant, Site: name, Domain: "default", View: "internal", Prefix: n.prefix.String(), Zone: p.Zone, Reverse: n.reverse, SubnetID: id}
	return Site{Name: name, Delegated: delegated,
		Provider: provider.Config{Scope: scope, API: api, KeyFile: "/etc/zonectl/pdns.key", Socket: socket, Authority: authority, Resolver: netip.AddrPortFrom(n.own, 53).String(), RecordTTL: 300},
		// This server belongs to zonectl alone, so it may change it from the start.
		Grant: provider.Grant{Scope: scope, API: api, Socket: socket, Lock: lock, Exclusive: true}}
}

const written = "Written by zonectl stack. See README.txt beside the script that installed it."

// powerdns keeps the zones in one file. Clients never ask this service. They ask
// the resolver, which asks here.
func powerdns(key string) string {
	return "# " + written + `
launch=gsqlite3
gsqlite3-database=/var/lib/powerdns/zonectl.sqlite3
gsqlite3-dnssec=yes
local-address=127.0.0.1
local-port=5300
api=yes
api-key=` + key + `
webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
security-poll-suffix=
`
}

func (p Profile) resolver(nets []network, key string) (string, error) {
	listen, allow, zones := []string{"127.0.0.1"}, []string{"127.0.0.0/8"}, []string{strings.TrimSuffix(p.Zone, ".") + "=" + authority}
	for _, n := range nets {
		listen = append(listen, n.own.String())
		allow = append(allow, n.prefix.String())
		zones = append(zones, strings.TrimSuffix(n.reverse, ".")+"="+authority)
	}
	for _, text := range p.Networks {
		n, err := netip.ParsePrefix(text)
		if err != nil || n.Masked() != n || n.Bits() == 0 {
			return "", errors.New("Networks lists networks such as 198.51.100.0/24, and never the whole internet")
		}
		allow = append(allow, n.String())
	}
	out := "# " + written + "\n# The resolver reads this folder in the order of the names. It needs the lines\n# forward-zones and forward-zones-recurse before the files that zonectl adds.\nlocal-address=" + strings.Join(listen, ",") + "\nallow-from=" + strings.Join(allow, ",") + "\nforward-zones=" + strings.Join(zones, ",") + "\n"
	var others []string
	for _, text := range p.Forwarders {
		a, err := netip.ParseAddr(text)
		if err != nil || a.IsLoopback() || slices.ContainsFunc(nets, func(n network) bool { return n.own == a }) {
			return "", errors.New("Forwarders lists the addresses of other resolvers")
		}
		others = append(others, a.String())
	}
	out += "forward-zones-recurse="
	if len(others) > 0 {
		out += ".=" + strings.Join(others, ";")
	}
	out += "\nwebserver=yes\nwebserver-address=127.0.0.1\nwebserver-port=8082\napi-key=" + key + "\napi-config-dir=/etc/powerdns/recursor.d\n"
	// Nobody outside gets the number of queries or versions of this server.
	return out + "dnssec=validate\nlua-config-file=/etc/powerdns/zonectl.lua\nsecurity-poll-suffix=\n", nil
}

// trust loads the keys of the internet's root. Zones that exist only here have no
// chain to it, so the resolver must not ask for a proof.
func (p Profile) trust(nets []network) string {
	out := "-- " + written + "\ndofile(\"/usr/share/pdns-recursor/lua-config/rootkeys.lua\")\n"
	if !p.Public {
		out += fmt.Sprintf("addNTA(%q, \"exists only here\")\n", p.Zone)
	}
	for _, n := range nets {
		out += fmt.Sprintf("addNTA(%q, \"exists only here\")\n", n.reverse)
	}
	return out
}

type object = map[string]any

func (p Profile) kea4(n network) []byte {
	life := p.LeaseHours * 3600
	options := []object{{"name": "domain-name-servers", "data": n.own.String()}, {"name": "domain-name", "data": strings.TrimSuffix(p.Zone, ".")}, {"name": "domain-search", "data": strings.TrimSuffix(p.Zone, ".")}}
	if n.router.IsValid() {
		options = append(options, object{"name": "routers", "data": n.router.String()})
	}
	return kea("Dhcp4", object{
		"interfaces-config": object{"interfaces": []string{p.Interface + "/" + n.own.String()}},
		"authoritative":     true,
		"valid-lifetime":    life, "renew-timer": life / 2, "rebind-timer": life / 8 * 7,
		"subnet4": []object{{"id": subnet4, "subnet": n.prefix.String(), "pools": []object{{"pool": p.Pool.First + " - " + p.Pool.Last}}, "option-data": options, "reservations": []object{}}},
	}, "4")
}

func (p Profile) kea6(n network) []byte {
	life := p.LeaseHours * 3600
	subnet := object{"id": subnet6, "subnet": n.prefix.String(), "interface": p.Interface, "pools": []object{{"pool": p.IPv6.Pool.First + " - " + p.IPv6.Pool.Last}}, "reservations": []object{},
		"option-data": []object{{"name": "dns-servers", "data": n.own.String()}, {"name": "domain-search", "data": strings.TrimSuffix(p.Zone, ".")}}}
	if p.IPv6.Delegation != "" {
		d := netip.MustParsePrefix(p.IPv6.Delegation)
		subnet["pd-pools"] = []object{{"prefix": d.Addr().String(), "prefix-len": d.Bits(), "delegated-len": p.IPv6.DelegatedBits}}
	}
	return kea("Dhcp6", object{
		"interfaces-config": object{"interfaces": []string{p.Interface}},
		"valid-lifetime":    life, "preferred-lifetime": life / 8 * 7, "renew-timer": life / 2, "rebind-timer": life / 4 * 3,
		"subnet6": []object{subnet},
	}, "6")
}

// kea adds what both services need. The folder of the hook differs between
// processors, so the script fills it in.
func kea(name string, conf object, family string) []byte {
	conf["control-socket"] = object{"socket-type": "unix", "socket-name": "/run/kea/kea" + family + "-ctrl-socket"}
	conf["hooks-libraries"] = []object{{"library": "@HOOKS@/libdhcp_lease_cmds.so"}}
	conf["lease-database"] = object{"type": "memfile", "persist": true, "name": "/var/lib/kea/kea-leases" + family + ".csv", "lfc-interval": 3600}
	conf["expired-leases-processing"] = object{"reclaim-timer-wait-time": 10, "flush-reclaimed-timer-wait-time": 25, "hold-reclaimed-time": 3600}
	raw, _ := json.MarshalIndent(object{name: conf}, "", "  ")
	return append(raw, '\n')
}

// settings tells the scripts about this server. Every value was checked, so none
// of them can hold a command.
func (p Profile) settings(nets []network) string {
	six, reverse6 := "", ""
	if len(nets) > 1 {
		six, reverse6 = nets[1].own.String(), nets[1].reverse
	}
	return fmt.Sprintf("SITE=%s\nINTERFACE=%s\nADDRESS=%s\nADDRESS6=%s\nZONE=%s\nREVERSE=%s\nREVERSE6=%s\n", p.Site, p.Interface, nets[0].own, six, p.Zone, nets[0].reverse, reverse6)
}
