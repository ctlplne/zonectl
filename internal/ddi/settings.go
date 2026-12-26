// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

// Two more kinds of settings change like record sets: which servers the resolver
// asks for a zone, under the type FORWARD, and what the DHCP server gives to the
// devices of this subnet, under the type DHCP.
const (
	ForwardType = "FORWARD"
	DHCPType    = "DHCP"
	// DHCPZone ends the name of every DHCP setting. It is no DNS zone.
	DHCPZone = "dhcp."
	// PoolName and BlockName hold what the server gives away. Any other name is a
	// time or an option.
	PoolName  = "pool"
	BlockName = "prefix-pool"
)

// Setting tells whether a type stands for a setting of a server and not for
// records in a zone.
func Setting(typ string) bool {
	return typ == PolicyType || typ == AccessType || typ == ForwardType || typ == DHCPType
}

// Holder names the server that keeps a set of this type.
func Holder(typ string) string {
	switch typ {
	case DHCPType:
		return "the DHCP server"
	case AccessType, ForwardType:
		return "the resolver"
	}
	return "the DNS provider"
}

// Holder names the server of a change, if all its sets are at one.
func (c RecordChange) Holder() string {
	out := ""
	for _, s := range c.Sets {
		if out = cmp.Or(out, Holder(s.Type)); out != Holder(s.Type) {
			return "one of the servers"
		}
	}
	return out
}

// Title names a set in a list that has nothing else to tell its kind.
func (c SetChange) Title() string {
	if Setting(c.Type) && c.Type != PolicyType {
		return c.Type + " " + Shown(c.Name, c.Type, "")
	}
	return Readable(c.Name)
}

// Shown is the name of a set as people write it, without the zones that only
// this program uses.
func Shown(name, typ, policy string) string {
	switch typ {
	case PolicyType:
		return Readable(strings.TrimSuffix(Trigger(policy, name), "."))
	case AccessType:
		return strings.TrimSuffix(name, ".")
	case DHCPType:
		return strings.TrimSuffix(name, "."+DHCPZone)
	}
	return Readable(name)
}

// DHCPTimes maps the times of a lease to the names that Kea has for them.
var DHCPTimes = map[string]string{"lease-time": "valid-lifetime", "renew-time": "renew-timer", "rebind-time": "rebind-timer", "preferred-time": "preferred-lifetime"}

// textOptions hold one text. Kea sends only the part before a comma, unless a
// backslash stands before it.
var textOptions = []string{"host-name", "merit-dump", "domain-name", "root-path", "extensions-path", "nis-domain", "vendor-class-identifier", "nisplus-domain-name", "tftp-server-name",
	"boot-file-name", "nds-tree-name", "nds-context", "pcode", "tcode", "v4-captive-portal", "bootfile-url", "new-posix-timezone", "new-tzdb-timezone", "v6-captive-portal"}

// listOptions hold members of one kind, so one can join or leave.
var listOptions = []string{"routers", "time-servers", "name-servers", "domain-name-servers", "log-servers", "cookie-servers", "lpr-servers", "nis-servers", "ntp-servers", "netbios-name-servers",
	"netbios-dd-server", "nisplus-servers", "smtp-server", "pop-server", "nntp-server", "www-server", "domain-search", "sip-server-dns", "sip-server-addr", "dns-servers", "nisp-servers", "sntp-servers"}

var settingName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$`)

// settingOwner returns the zone and the name of a setting.
func (r RecordRules) settingOwner(text, typ string) (zone, name string, err error) {
	if typ == DHCPType {
		text = strings.TrimSuffix(strings.TrimSuffix(text, "."), "."+strings.TrimSuffix(DHCPZone, "."))
		if !settingName.MatchString(text) {
			return "", "", errors.New("the name for DHCP is pool, lease-time, renew-time, rebind-time or an option such as routers or domain-name-servers")
		}
		// Only an option that somebody defined can have capital letters.
		if r.sets()[text+"."+DHCPZone] == nil {
			text = strings.ToLower(text)
		}
		text = cmp.Or(map[string]string{"pools": PoolName, "prefix-pools": BlockName}[text], text)
		return DHCPZone, text + "." + DHCPZone, nil
	}
	if text == "." {
		return AccessName, ".", nil
	}
	if name, err = domainName(text, false); err != nil {
		return "", "", err
	}
	if len(labels(strings.TrimSuffix(name, "."))) == 1 && !strings.HasSuffix(text, ".") {
		return "", "", fmt.Errorf("write the full name of the zone instead of %q", text)
	}
	return AccessName, name, nil
}

// forwardValue reads one server. The word before it says what kind it is.
func forwardValue(value string) (string, error) {
	kind, to, _ := strings.Cut(strings.Join(strings.Fields(strings.ToLower(value)), " "), " ")
	bad := errors.New("write authority or resolver and the address of the server, such as authority 198.51.100.53 or resolver 198.51.100.53:5353")
	at, err := netip.ParseAddrPort(to)
	if err != nil {
		var ip netip.Addr
		ip, err = netip.ParseAddr(strings.Trim(to, "[]"))
		at = netip.AddrPortFrom(ip, 53)
	}
	if ip := at.Addr(); err != nil || kind != "authority" && kind != "resolver" || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || at.Port() == 0 {
		return "", bad
	}
	return kind + " " + at.String(), nil
}

// PoolText spells a pool in the one way that this program compares. Kea writes a
// range as a network if it can.
func PoolText(pool string) (string, error) {
	lo, hi, err := PoolRange(pool)
	if err != nil {
		return "", fmt.Errorf("write the pool %q as its first and last address, such as 192.0.2.100 - 192.0.2.199", pool)
	}
	return lo.String() + " - " + hi.String(), nil
}

// BlockText spells a block from which routers get their networks.
func BlockText(p netip.Prefix, length int) string {
	return fmt.Sprintf("%s in parts of /%d", p, length)
}

// Block6 reads such a block.
func Block6(text string) (netip.Prefix, int, error) {
	bad := fmt.Errorf("write %q as a block and the size of each part, such as 2001:db8:80::/44 in parts of /56", text)
	f := strings.Fields(text)
	if len(f) < 2 || len(f) > 2 && strings.Join(f[1:len(f)-1], " ") != "in parts of" {
		return netip.Prefix{}, 0, bad
	}
	p, err := netip.ParsePrefix(f[0])
	n, e := strconv.Atoi(strings.TrimPrefix(f[len(f)-1], "/"))
	if err != nil || e != nil || p != p.Masked() || !p.Addr().Is6() || p.Addr().Is4In6() {
		return netip.Prefix{}, 0, bad
	}
	if n < p.Bits() || n > 64 {
		return netip.Prefix{}, 0, fmt.Errorf("a router needs between a /%d and a /64 from %s", p.Bits(), p)
	}
	return p, n, nil
}

// optionParts splits the data of an option at its commas. A backslash keeps a
// comma in the text.
func optionParts(data string) []string {
	var out []string
	var part strings.Builder
	add := func() {
		if s := strings.TrimSpace(part.String()); s != "" {
			out = append(out, s)
		}
		part.Reset()
	}
	kept := false
	for _, c := range []byte(data) {
		if c == ',' && !kept {
			add()
			continue
		}
		kept = c == '\\' && !kept
		part.WriteByte(c)
	}
	add()
	return out
}

// OptionText spells the data of an option in one way.
func OptionText(name, data string) string {
	if slices.Contains(textOptions, name) {
		return data
	}
	return strings.Join(optionParts(data), ", ")
}

func dhcpValue(name, value string) (string, error) {
	name = strings.TrimSuffix(name, "."+DHCPZone)
	switch {
	case name == PoolName:
		return PoolText(value)
	case name == BlockName:
		p, n, err := Block6(value)
		return BlockText(p, n), err
	case DHCPTimes[name] != "":
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || n < 60 || n > 365*86400 {
			return "", errors.New(name + " is a number of seconds, from 60 to 31536000")
		}
		return strconv.FormatUint(n, 10), nil
	case strings.ContainsFunc(value, unicode.IsControl) || len(value) > 1000:
		return "", errors.New("write the data of an option in one line of up to 1000 bytes")
	case slices.Contains(textOptions, name):
		return strings.Join(optionParts(value), `\,`), nil
	}
	return OptionText(name, value), nil
}

// optionSet puts the lines for one option together. Its members have an order,
// so they stay one value.
func optionSet(name string, old, add, remove []string, whole bool) ([]string, error) {
	name = strings.TrimSuffix(name, "."+DHCPZone)
	if !whole && !slices.Contains(listOptions, name) {
		return nil, errors.New("use set with the complete value for " + name)
	}
	if whole && len(add) > 1 && slices.Contains(textOptions, name) {
		return nil, errors.New(name + " takes one text")
	}
	if whole {
		return []string{strings.Join(add, ", ")}, nil
	}
	parts := optionParts(strings.Join(old, ", "))
	for _, v := range optionParts(strings.Join(remove, ", ")) {
		if !slices.Contains(parts, v) {
			return nil, errors.New(name + " does not have the value " + v)
		}
		parts = slices.DeleteFunc(parts, func(x string) bool { return x == v })
	}
	for _, v := range optionParts(strings.Join(add, ", ")) {
		if !slices.Contains(parts, v) {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		return nil, nil
	}
	return []string{strings.Join(parts, ", ")}, nil
}

// anOption tells whether a set is an option and not a pool, a block or a time.
func (c SetChange) anOption() bool {
	name := strings.TrimSuffix(c.Name, "."+DHCPZone)
	return c.Type == DHCPType && name != PoolName && name != BlockName && DHCPTimes[name] == ""
}

// OptionName returns the name of an option among the settings of a subnet. It is
// empty for a pool, a block, a time and settings of others.
func OptionName(r Record) string {
	if !(SetChange{Type: r.Type, Name: r.Name}).anOption() {
		return ""
	}
	return strings.TrimSuffix(r.Name, "."+DHCPZone)
}

// PlainOptions lists the options that a subnet has of its own and gives to every
// device, if their data is all that belongs to them.
func PlainOptions(settings []Record) map[string]string {
	out := map[string]string{}
	for _, r := range settings {
		if name := OptionName(r); name != "" && r.Policy == "" && len(r.Values) == 1 {
			out[name] = r.Values[0]
		}
	}
	return out
}

// DHCPServer is what the rules must know about the subnet besides its settings.
type DHCPServer struct {
	// Delegated is the range from which zonectl gives addresses to devices.
	Delegated Range
	// General holds what applies while the subnet has no value of its own.
	General map[string]string
	// Reserved maps the fixed addresses to the names of their devices.
	Reserved map[string]string
	// Special says why the data of an option is not all that belongs to it.
	Special map[string]string
	// Fixed says why nothing can change here. It is empty if something can.
	Fixed string
	// Pair names the two servers of a redundant pair. A change reaches the last
	// one last, and the settings shown here are its own.
	Pair []string
	// Apart names the settings in which those two differ.
	Apart []string
}

// Forwarded lists the zones whose servers a change here has set. The others come
// from the configuration of the resolver.
func Forwarded(changes []RecordChange) map[string]bool {
	sent := slices.DeleteFunc(slices.Clone(changes), func(c RecordChange) bool { return c.Sent == nil })
	slices.SortStableFunc(sent, func(a, b RecordChange) int { return a.Sent.Compare(*b.Sent) })
	out := map[string]bool{}
	for _, c := range sent {
		for _, s := range c.Sets {
			switch {
			case s.Type != ForwardType:
			case s.After != nil:
				out[s.Name] = true
			case c.Published != nil:
				// Before that, a removal was only tried, and the servers can still be ours.
				delete(out, s.Name)
			}
		}
	}
	return out
}

// half finds a zone for which the resolver asks the right servers, but as if they
// held the zone themselves. That is the first of two steps to a change that lets
// them look further. It returns -1 if there is none.
func (c SetChange) half(records []Record) int {
	if c.Type != ForwardType || c.After == nil {
		return -1
	}
	var first []string
	for _, v := range c.After.Values {
		server, further := strings.CutPrefix(v, "resolver ")
		if !further {
			return -1
		}
		first = append(first, "authority "+server)
	}
	slices.Sort(first)
	if c.Before != nil && slices.Equal(c.Before.Values, first) {
		return -1
	}
	return slices.IndexFunc(records, func(r Record) bool {
		return r.Type == ForwardType && r.Name == c.Name && slices.Equal(r.Values, first)
	})
}

// Half tells the same to the writer.
func (c SetChange) Half(records []Record) bool { return c.half(records) >= 0 }

// forwarder returns the closest forwarded zone at or above a name.
func (z zoneSets) forwarder(name string) string {
	best := ""
	for zone, sets := range z {
		if sets[ForwardType] != nil && dns.IsSubDomain(zone, name) && (best == "" || dns.CountLabel(zone) > dns.CountLabel(best)) {
			best = zone
		}
	}
	return best
}

// zoneText names a forwarded zone. The root stands for every name without a
// closer rule.
func zoneText(name string) string {
	if name == "." {
		return "all other names"
	}
	return name
}

func (r RecordRules) checkForward(c SetChange, z zoneSets, own []string, note func(string, ...any)) error {
	// The resolver may ask the servers of a further zone for it. For the two zones of
	// the site, its own configuration does that.
	further := !slices.Contains([]string{r.Scope.Zone, r.Scope.Reverse, r.Policy}, c.Name) && slices.Contains(own, c.Name)
	for _, zone := range append(slices.Clone(own), r.Policy) {
		if zone != "" && zone != c.Name && dns.IsSubDomain(zone, c.Name) || zone == c.Name && !further {
			return errors.New(c.Name + " belongs to this site's own zone " + zone + ". Delegate a part of it with NS records instead")
		}
	}
	if c.Before != nil && !r.Own[c.Name] {
		return errors.New("the resolver's own configuration decides about " + zoneText(c.Name) + ". Change it there")
	}
	if c.After == nil {
		if wider := z.forwarder(c.Name); wider != "" {
			note("The rule for %s will decide about %s then.", zoneText(wider), c.Name)
		} else {
			note("The resolver will look for the servers of %s itself again.", c.Name)
		}
		return nil
	}
	kinds := map[string]bool{}
	var servers []string
	for _, v := range c.After.Values {
		kind, to, _ := strings.Cut(v, " ")
		kinds[kind] = true
		if to == r.Resolver || slices.Contains(r.Self, to) {
			return errors.New("the resolver would ask itself at " + to)
		}
		if further && (kind != "authority" || !slices.Contains(r.Homes[c.Name], to)) {
			only := "none is known"
			if homes := r.Homes[c.Name]; len(homes) > 0 {
				only = "authority " + strings.Join(homes, " or ")
			}
			return errors.New(c.Name + " is a zone of this site, so the resolver may ask only its own servers for it: " + only)
		}
		servers = append(servers, to)
	}
	switch {
	case len(kinds) > 1:
		return errors.New("name either only servers that hold the zone (authority) or only other resolvers (resolver)")
	case c.Name == "." && kinds["authority"]:
		return errors.New("for every other name, give other resolvers, such as resolver 198.51.100.53")
	case c.Name == ".":
		note("The resolver will ask %s for every name without a rule of its own. If they are silent, only such names get an answer.", some5(servers))
	default:
		note("Everyone who asks this resolver gets the answers of %s for %s and everything below it.", some5(servers), c.Name)
	}
	if kinds["authority"] {
		note("These servers must hold %s themselves. The resolver does not ask them to look further.", c.Name)
	}
	var led []string
	for _, zone := range own {
		if zone != c.Name && z.forwarder(zone) == c.Name {
			led = append(led, zone)
		}
	}
	if len(led) == 1 {
		note("The resolver will ask them for your own zone %s as well, because it has no closer rule for it.", led[0])
	} else if len(led) > 1 {
		note("The resolver will ask them for your own zones as well, because it has no closer rule for these: %s.", some5(led))
	}
	return nil
}

// dhcp returns the value that applies to the devices of this subnet.
func (r RecordRules) dhcp(z zoneSets, name string) string {
	if x := z[name+"."+DHCPZone][DHCPType]; x != nil {
		return strings.Join(x.Values, "\n")
	}
	return r.DHCP.General[name]
}

func isDHCP(c SetChange) bool { return c.Type == DHCPType }

// Learned is how long a device can keep the DHCP settings from before a change.
// It asks the server again before its lease ends.
func (r RecordRules) Learned(changes []SetChange) time.Duration {
	if !slices.ContainsFunc(changes, isDHCP) {
		return 0
	}
	longest := 0
	for _, z := range []zoneSets{r.after(Reverse(changes)), r.after(changes)} {
		n, _ := strconv.Atoi(r.dhcp(z, "lease-time"))
		longest = max(longest, n)
	}
	return time.Duration(longest) * time.Second
}

// checkDHCP looks at the whole subnet as the changes leave it.
func (r RecordRules) checkDHCP(changes []SetChange, note func(string, ...any)) error {
	if r.DHCP.Fixed != "" {
		return errors.New("zonectl cannot change these DHCP settings: " + r.DHCP.Fixed)
	}
	own, err := netip.ParsePrefix(r.Scope.Prefix)
	if err != nil {
		return err
	}
	was, is := r.sets(), r.after(changes)
	touched := map[string]bool{}
	for _, c := range changes {
		name := strings.TrimSuffix(c.Name, "."+DHCPZone)
		touched[name] = true
		general := r.DHCP.General[name]
		switch {
		case !r.Scope.V6() && (name == "preferred-time" || name == BlockName):
			return errors.New(name + " exists only for IPv6")
		case name == PoolName, name == BlockName:
		case c.After != nil && len(c.After.Values) != 1:
			return errors.New(name + " takes one value")
		case c.After == nil && general != "":
			note("Without its own %s, the subnet uses the general one of the DHCP server: %s.", name, general)
		case c.After == nil && name == "routers":
			note("Devices will no longer get a router, so they reach only their own network.")
		case c.After == nil && DHCPTimes[name] == "":
			note("Devices will no longer get the option %s.", name)
		case c.Before == nil && general != "":
			note("The subnet uses the general %s of the DHCP server so far: %s.", name, general)
		}
	}
	if touched[PoolName] || touched[BlockName] {
		if err := r.checkPools(was, is, own, note); err != nil {
			return err
		}
	}
	if err := r.checkTimes(is, touched, note); err != nil {
		return err
	}
	resolver := map[bool]string{false: "domain-name-servers", true: "dns-servers"}[r.Scope.V6()]
	if at, err := netip.ParseAddrPort(r.Resolver); touched[resolver] && err == nil && !slices.Contains(optionParts(r.dhcp(is, resolver)), at.Addr().String()) {
		note("Devices will no longer ask the resolver of this site, %s. zonectl can then not verify a new device here.", at.Addr())
	}
	if touched["routers"] {
		for _, text := range optionParts(r.dhcp(is, "routers")) {
			if ip, err := netip.ParseAddr(text); err != nil || !own.Contains(ip) {
				return fmt.Errorf("%q is not an address inside %s, so devices could not reach that router", text, own)
			}
		}
	}
	if life := r.Learned(changes); life > 0 {
		note("Devices that already have an address learn this when they renew it, at the latest after %s.", seconds(int64(life/time.Second)))
	}
	return nil
}

func (r RecordRules) checkTimes(z zoneSets, touched map[string]bool, note func(string, ...any)) error {
	any := false
	for name := range DHCPTimes {
		any = any || touched[name]
	}
	if !any {
		return nil
	}
	number := func(name string) int64 { n, _ := strconv.ParseInt(r.dhcp(z, name), 10, 64); return n }
	life, renew, rebind := number("lease-time"), number("renew-time"), number("rebind-time")
	shown := func(n int64) string {
		if n == 0 {
			return "not set"
		}
		return seconds(n)
	}
	if life > 0 && (renew >= life || rebind >= life) || renew > 0 && rebind > 0 && renew >= rebind {
		return fmt.Errorf("a device renews first (%s), then asks any server (%s), and at last loses its address (%s). The three times must grow in this order", shown(renew), shown(rebind), shown(life))
	}
	if p := number("preferred-time"); r.Scope.V6() && p > life && life > 0 {
		return errors.New("preferred-time must not be longer than lease-time")
	}
	if life > 0 && life < 600 {
		note("Devices lose their address if the DHCP server is away for %s.", seconds(life))
	}
	return nil
}

type stretch struct{ lo, hi netip.Addr }

func (s stretch) meets(x stretch) bool { return !s.hi.Less(x.lo) && !x.hi.Less(s.lo) }

// given lists what the subnet gives away.
func (z zoneSets) given() (pools []stretch, blocks []netip.Prefix, err error) {
	if x := z[PoolName+"."+DHCPZone][DHCPType]; x != nil {
		for _, v := range x.Values {
			lo, hi, err := PoolRange(v)
			if err != nil {
				return nil, nil, err
			}
			pools = append(pools, stretch{lo, hi})
		}
	}
	if x := z[BlockName+"."+DHCPZone][DHCPType]; x != nil {
		for _, v := range x.Values {
			p, _, err := Block6(v)
			if err != nil {
				return nil, nil, err
			}
			blocks = append(blocks, p)
		}
	}
	return pools, blocks, nil
}

func (r RecordRules) checkPools(was, is zoneSets, own netip.Prefix, note func(string, ...any)) error {
	had, _, err := was.given()
	if err != nil {
		return err
	}
	pools, blocks, err := is.given()
	if err != nil {
		return err
	}
	_, last, err := PoolRange(own.String())
	if err != nil {
		return err
	}
	all := []stretch{}
	for _, p := range pools {
		if !own.Contains(p.lo) || !own.Contains(p.hi) || p.lo == own.Addr() || own.Addr().Is4() && p.hi == last {
			return fmt.Errorf("the pool %s - %s must lie inside %s, without its first and last address", p.lo, p.hi, own)
		}
		all = append(all, p)
	}
	for _, b := range blocks {
		lo, hi, err := PoolRange(b.String())
		if err != nil {
			return err
		}
		all = append(all, stretch{lo, hi})
	}
	for i, p := range all {
		if slices.ContainsFunc(all[:i], p.meets) {
			return fmt.Errorf("%s - %s overlaps another pool", p.lo, p.hi)
		}
	}
	covers := func(list []stretch, ip netip.Addr) bool { return slices.ContainsFunc(list, stretch{ip, ip}.meets) }
	lo, e1 := netip.ParseAddr(r.DHCP.Delegated.First)
	hi, e2 := netip.ParseAddr(r.DHCP.Delegated.Last)
	if e1 == nil && e2 == nil && slices.ContainsFunc(all, stretch{lo, hi}.meets) {
		return fmt.Errorf("zonectl gives the addresses from %s to %s to devices with a name, so no pool may hold them", lo, hi)
	}
	for _, text := range append(optionParts(r.dhcp(is, "routers")), r.Servers...) {
		if ip, err := netip.ParseAddr(text); err == nil && covers(all, ip) && !covers(had, ip) {
			return errors.New("the pool would give away " + text + ", the address of a router or DNS server")
		}
	}
	// The DHCP server does not look whether somebody already uses an address.
	taken := []string{}
	use := func(address, name string) {
		if ip, err := netip.ParseAddr(address); err == nil && covers(pools, ip) && !covers(had, ip) {
			taken = append(taken, address+" ("+cmp.Or(strings.TrimSuffix(name, "."), "fixed")+")")
		}
	}
	for _, x := range r.Records {
		switch x.Type {
		case "A", "AAAA":
			for _, v := range x.Values {
				use(v, x.Name)
			}
		case "PTR":
			use(ReverseAddress(x.Name), strings.Join(x.Values, " "))
		}
	}
	for _, address := range slices.Sorted(maps.Keys(r.DHCP.Reserved)) {
		use(address, r.DHCP.Reserved[address])
	}
	if len(taken) > 0 {
		note("The pool will hold addresses that already have a name or a device: %s. Make sure that no device uses one of them by hand.", some5(taken))
	}
	if len(pools) == 0 {
		note("Without a pool, only devices with a fixed address get one.")
	}
	if len(blocks) > 0 {
		note("Routers get their networks from these blocks. Make sure that they lead here and that nothing else uses them.")
	}
	return nil
}

// Leaving tells which devices hold an address that leaves the pools.
func (r RecordRules) Leaving(changes []SetChange, leases []Lease, now time.Time) string {
	had, _, e1 := r.sets().given()
	pools, _, e2 := r.after(changes).given()
	if e1 != nil || e2 != nil {
		return ""
	}
	n := 0
	for _, l := range leases {
		if ip, err := netip.ParseAddr(l.Address); err == nil && active(l, now) {
			at := stretch{ip, ip}
			if slices.ContainsFunc(had, at.meets) && !slices.ContainsFunc(pools, at.meets) {
				n++
			}
		}
	}
	switch n {
	case 0:
		return ""
	case 1:
		return "One device has an address that leaves the pools now. It gets another one when it renews."
	}
	return fmt.Sprintf("%d devices have an address that leaves the pools now. They get another one when they renew.", n)
}
