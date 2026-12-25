// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// A record change sets or removes whole record sets of a site's zones, after
// another person approved exactly those sets. Names that zonectl publishes for
// devices belong to their own changes.

const (
	// MaxRecordSets limits one change, so that it can be reviewed.
	MaxRecordSets  = 200
	maxSetValues   = 100
	maxSetBytes    = 32 << 10
	newRecordTTL   = 3600
	longestTTL     = 7 * 24 * 3600
	namedInMessage = 5
)

// SetState is a record set at one moment.
type SetState struct {
	TTL    uint32
	Values []string
}

// SetChange takes one record set from Before to After. Before is missing for a
// new set and After for a removed one.
type SetChange struct {
	Zone, Name, Type string
	Before           *SetState `json:",omitempty"`
	After            *SetState `json:",omitempty"`
}

func (c SetChange) Label() string {
	if c.Type == DHCPType {
		return "the DHCP setting " + Shown(c.Name, c.Type, "")
	}
	return c.key()
}

func (c SetChange) key() string { return c.Name + " " + c.Type }

// RecordStep is one line of a record sheet.
type RecordStep struct {
	Line                      int
	Action, Name, Type, Value string
	TTL                       *uint32
}

var recordColumns = []string{"action", "name", "type", "ttl", "value"}

// ReadRecordSheet reads record changes as spreadsheets save them, one value in
// each line.
func ReadRecordSheet(text string) ([]RecordStep, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	src := csv.NewReader(strings.NewReader(text))
	if head, _, _ := strings.Cut(text, "\n"); strings.Count(head, ";") > strings.Count(head, ",") {
		src.Comma = ';'
	}
	head, err := src.Read()
	if err != nil {
		return nil, errors.New("the sheet needs a first line with column names")
	}
	for i, title := range head {
		head[i] = strings.ToLower(strings.TrimSpace(title))
		if !slices.Contains(recordColumns, head[i]) || slices.Contains(head[:i], head[i]) {
			return nil, fmt.Errorf("the columns are %s, each once. %q is not one of them or is there twice", strings.Join(recordColumns, ", "), title)
		}
	}
	for _, title := range []string{"name", "type"} {
		if !slices.Contains(head, title) {
			return nil, errors.New("the sheet needs the columns name and type")
		}
	}
	var out []RecordStep
	for {
		row, err := src.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the sheet cannot be read: %w", err)
		}
		line, _ := src.FieldPos(0)
		s := RecordStep{Line: line, Action: "set"}
		empty := true
		for i, cell := range row {
			cell = unquoted(strings.TrimSpace(cell))
			if cell == "" {
				continue
			}
			empty = false
			switch head[i] {
			case "action":
				s.Action = strings.ToLower(cell)
			case "name":
				s.Name = cell
			case "type":
				s.Type = strings.ToUpper(cell)
			case "value":
				s.Value = cell
			case "ttl":
				n, err := strconv.ParseUint(cell, 10, 32)
				if err != nil {
					return nil, fmt.Errorf("line %d: a lifetime is a number of seconds", line)
				}
				ttl := uint32(n)
				s.TTL = &ttl
			}
		}
		if empty {
			continue
		}
		if len(out) == MaxRecordSets*10 {
			return nil, errors.New("this sheet is too long to review")
		}
		if !slices.Contains([]string{"set", "add", "remove", "delete"}, s.Action) {
			return nil, fmt.Errorf("line %d: the action is set, add, remove or delete", line)
		}
		if s.Name == "" || s.Type == "" || (s.Value == "") != (s.Action == "delete") {
			return nil, fmt.Errorf("line %d: give a name, a type and a value. Only delete has no value", line)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("the sheet has no lines")
	}
	return out, nil
}

// labels splits a name at its dots. A dot after a backslash belongs to a label.
func labels(name string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		switch {
		case name[i] == '\\' && i+1 < len(name):
			b.WriteByte(name[i])
			i++
			b.WriteByte(name[i])
		case name[i] == '.':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(name[i])
		}
	}
	return append(out, b.String())
}

// instance tells whether the first label is the name of a service for people,
// such as "Office Printer" in Office Printer._ipp._tcp. It may hold any text.
func instance(parts []string) bool {
	return len(parts) > 2 && !strings.HasPrefix(parts[0], "_") && strings.HasPrefix(parts[1], "_") && (strings.EqualFold(parts[2], "_tcp") || strings.EqualFold(parts[2], "_udp"))
}

// plainLabel writes the bytes of a label in the one way that this program
// compares. DNS servers spell a space or a dot inside a label differently.
func plainLabel(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' && i+1 < len(p) {
			if n, err := strconv.ParseUint(p[i+1:min(i+4, len(p))], 10, 8); err == nil && i+3 < len(p) {
				c = byte(n)
				i += 3
			} else {
				c = p[i+1]
				i++
			}
		}
		switch {
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + 'a' - 'A')
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '*', c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\%03d`, c)
		}
	}
	return b.String()
}

// CanonicalName spells a stored name in the one way that this program compares.
func CanonicalName(name string) string {
	parts := labels(strings.TrimSuffix(name, "."))
	for i, p := range parts {
		parts[i] = plainLabel(p)
	}
	return strings.Join(parts, ".") + "."
}

var names = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.ValidateLabels(true), idna.StrictDomainName(false))

func ascii(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r >= utf8.RuneSelf }) < 0
}

// domainName brings a full name into the form in which DNS stores it. host
// demands the characters of a host name.
func domainName(text string, host bool) (string, error) {
	text = strings.TrimSuffix(text, ".")
	if text == "" || !utf8.ValidString(text) {
		return "", errors.New("missing name")
	}
	parts := labels(text)
	service := instance(parts)
	for i, p := range parts {
		switch {
		case i == 0 && p == "*":
			continue
		case i == 0 && service:
			parts[i] = plainLabel(p)
			continue
		case !ascii(p) || strings.HasPrefix(strings.ToLower(p), "xn--"):
			a, err := names.ToASCII(p)
			if err == nil {
				_, err = names.ToUnicode(a)
			}
			if err != nil {
				return "", fmt.Errorf("%q is not a valid international name", p)
			}
			p = a
		}
		p = strings.ToLower(p)
		if !label.MatchString(strings.ReplaceAll(p, "_", "a")) || host && strings.Contains(p, "_") {
			return "", fmt.Errorf("%q cannot be part of this name. Use letters, digits and hyphens", parts[i])
		}
		parts[i] = p
	}
	name := strings.Join(parts, ".") + "."
	if _, ok := dns.IsDomainName(name); !ok {
		return "", errors.New("the name is too long")
	}
	return name, nil
}

// FullName reads a name as people type it. A single label belongs to the zone.
func FullName(text, zone string) (string, error) {
	text = strings.TrimSpace(text)
	if text != "" && len(labels(strings.TrimSuffix(text, "."))) == 1 && !strings.HasSuffix(text, ".") {
		text += "." + zone
	}
	return domainName(text, false)
}

// Readable shows a name as people write it.
func Readable(name string) string {
	parts := labels(name)
	for i, p := range parts {
		switch {
		case strings.HasPrefix(p, "xn--"):
			if u, err := names.ToUnicode(p); err == nil {
				parts[i] = u
			}
		case strings.Contains(p, `\`):
			var b []byte
			for at := 0; at < len(p); at++ {
				if p[at] == '\\' && at+3 < len(p) {
					if n, err := strconv.ParseUint(p[at+1:at+4], 10, 8); err == nil {
						b = append(b, byte(n))
						at += 3
						continue
					}
				}
				b = append(b, p[at])
			}
			if utf8.Valid(b) {
				parts[i] = string(b)
			}
		}
	}
	return strings.Join(parts, ".")
}

// owner finds the zone and the full name that a person means. A name without
// the zone at its end belongs to the forward zone.
func (r RecordRules) owner(text, typ string) (zone, name string, err error) {
	s := r.Scope
	switch typ {
	case AccessType:
		if strings.TrimSuffix(strings.ToLower(text), ".")+"." != AccessName {
			return "", "", errors.New("the name for ACCESS is resolver")
		}
		return AccessName, AccessName, nil
	case ForwardType, DHCPType:
		return r.settingOwner(text, typ)
	case PolicyType:
		if r.Policy == "" {
			return "", "", errors.New("this site has no response policy zone")
		}
		// People may write the rule's place in the policy zone as well.
		if name, err = domainName(strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(text), "."), "."+strings.TrimSuffix(r.Policy, ".")), false); err != nil {
			return "", "", err
		}
		if _, ok := dns.IsDomainName(name + r.Policy); !ok {
			return "", "", errors.New("the name is too long for the policy zone")
		}
		return r.Policy, name + r.Policy, nil
	}
	if ip, e := netip.ParseAddr(text); e == nil && typ == "PTR" {
		text, _ = dns.ReverseAddr(ip.String())
	}
	bare := strings.ToLower(strings.TrimSuffix(text, "."))
	full := strings.HasSuffix(text, ".")
	for _, z := range r.zones() {
		z = strings.TrimSuffix(z, ".")
		full = full || bare == z || strings.HasSuffix(bare, "."+z)
	}
	switch {
	case text == "@":
		text = s.Zone
	case !full:
		text += "." + s.Zone
	}
	host := typ == "A" || typ == "AAAA" || typ == "MX"
	if name, err = domainName(text, host); err != nil {
		return "", "", err
	}
	if zone = r.zoneOf(name, typ); zone == "" {
		return "", "", errors.New(name + " is not in a zone of this site")
	}
	return zone, name, nil
}

// Completed tells about names that look complete but got the zone of the site at
// their end. Whoever forgot a dot sees it here.
func (r RecordRules) Completed(steps []RecordStep) []string {
	var out []string
	for _, s := range steps {
		if _, err := netip.ParseAddr(s.Name); err == nil || Setting(s.Type) || strings.HasSuffix(s.Name, ".") {
			continue
		}
		zone, name, err := r.owner(s.Name, s.Type)
		typed, e := domainName(s.Name, false)
		parts := labels(strings.TrimSuffix(strings.TrimPrefix(typed, "*."), "."))
		// The names of services, such as _ldap._tcp, are usually written like this.
		if err != nil || e != nil || zone != r.Scope.Zone || name != typed+r.Scope.Zone || len(parts) < 2 || strings.HasPrefix(parts[len(parts)-1], "_") {
			continue
		}
		if text := oneDot(strings.TrimSuffix(s.Name, ".") + " is in no zone of this site, so it became " + Readable(name) + ". Write a dot at the end of a complete name."); !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

// target reads a name inside a value. A short name is refused, because zone
// files and people disagree about what it means.
func target(text string) (string, error) {
	if text == "." {
		return ".", nil
	}
	if !strings.Contains(strings.TrimSuffix(text, "."), ".") && !strings.HasSuffix(text, ".") {
		return "", fmt.Errorf("write the full name instead of %q", text)
	}
	return domainName(text, false)
}

// signerTypes are made by whoever signs the zone.
var signerTypes = []string{"RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "CDS", "CDNSKEY"}

// recordType refuses types that no person sets here.
func recordType(typ string) (string, error) {
	switch {
	case Setting(typ):
		return typ, nil
	case slices.Contains(signerTypes, typ):
		return "", errors.New(typ + " records come from the service that signs the zone")
	case typ == "SOA":
		return "", errors.New("the SOA record belongs to the DNS server")
	case typ == "DHCID":
		return "", errors.New("DHCID records belong to the DHCP server")
	case strings.HasPrefix(typ, "TYPE"):
		n, err := strconv.ParseUint(typ[4:], 10, 16)
		if known := dns.TypeToString[uint16(n)]; err != nil || known != "" {
			return "", errors.New("write the name of a known type, and TYPE with its number for any other")
		}
		return fmt.Sprintf("TYPE%d", n), nil
	}
	if n, ok := dns.StringToType[typ]; !ok || n == dns.TypeANY || n == dns.TypeAXFR || n == dns.TypeIXFR || n == dns.TypeOPT || n == dns.TypeTSIG {
		return "", errors.New(typ + " is not a record type")
	}
	return typ, nil
}

// recordValue checks one value and writes it the way DNS does.
func recordValue(name, typ, value string) (string, error) {
	f := strings.Fields(value)
	last := len(f) - 1
	switch typ {
	case PolicyType:
		return policyValue(value)
	case AccessType:
		return accessValue(value)
	case ForwardType:
		return forwardValue(value)
	case DHCPType:
		return dhcpValue(name, value)
	case "A", "AAAA":
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.Is4() != (typ == "A") || ip.IsUnspecified() || ip.IsMulticast() {
			return "", fmt.Errorf("%q is not an address for an %s record", value, typ)
		}
		return ip.String(), nil
	case "CNAME", "DNAME", "NS", "PTR":
		t, err := target(value)
		if err != nil || t == "." {
			return "", cmp.Or(err, errors.New("a target is missing"))
		}
		value = t
	case "MX", "SRV":
		if want := map[string]int{"MX": 2, "SRV": 4}[typ]; len(f) != want {
			return "", errors.New(map[string]string{"MX": "write an MX value as preference and host, such as 10 mail.example.com", "SRV": "write an SRV value as priority, weight, port and host, such as 0 5 389 dc.example.com"}[typ])
		}
		t, err := target(f[last])
		if err != nil {
			return "", err
		}
		f[last] = t
		value = strings.Join(f, " ")
	case "TXT":
		if strings.HasPrefix(value, `"`) {
			break
		}
		// Plain text. DNS stores it in pieces of up to 255 bytes.
		t := &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}}
		for rest := value; rest != ""; {
			n := min(len(rest), 255)
			t.Txt, rest = append(t.Txt, escapeText(rest[:n])), rest[n:]
		}
		value = strings.TrimPrefix(t.String(), t.Hdr.String())
	}
	// A short name inside any other value would mean a name of the root.
	const short = "zonectl-short-name."
	src := dns.NewZoneParser(strings.NewReader(name+" 60 IN "+typ+" "+value+"\n"), short, "")
	r, ok := src.Next()
	if _, more := src.Next(); !ok || more || src.Err() != nil || strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%q is not a valid %s value", value, typ)
	}
	stored := storedValue(typ, r)
	if strings.Contains(stored, short) {
		return "", fmt.Errorf("write full names in %q", value)
	}
	if n, err := dns.PackRR(r, make([]byte, dns.MaxMsgSize), 0, nil, false); err != nil || n > maxSetBytes {
		return "", fmt.Errorf("this %s value is too long for DNS", typ)
	}
	return stored, nil
}

// storedValue spells a value in the way in which both sides are compared. Names
// inside values get the same form as the names of records, because PowerDNS
// reads a space in them only as a number.
func storedValue(typ string, r dns.RR) string {
	switch x := r.(type) {
	case *dns.RFC3597:
		return fmt.Sprintf(`\# %d %s`, len(x.Rdata)/2, strings.ToLower(x.Rdata))
	case *dns.CNAME:
		return CanonicalName(x.Target)
	case *dns.DNAME:
		return CanonicalName(x.Target)
	case *dns.NS:
		return CanonicalName(x.Ns)
	case *dns.PTR:
		return CanonicalName(x.Ptr)
	case *dns.MX:
		return fmt.Sprintf("%d %s", x.Preference, CanonicalName(x.Mx))
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", x.Priority, x.Weight, x.Port, CanonicalName(x.Target))
	}
	return MoveValues(typ, []string{strings.TrimPrefix(r.String(), r.Header().String())})[0]
}

// SameSpelling brings the zones of any provider into the form in which record
// changes are compared.
func SameSpelling(records []Record) []Record {
	out := slices.Clone(records)
	for i := range out {
		r := &out[i]
		r.Name = CanonicalName(r.Name)
		r.Values = slices.Clone(r.Values)
		for n, v := range r.Values {
			if x, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", r.Name, r.TTL, r.Type, v)); err == nil && x != nil {
				r.Values[n] = storedValue(r.Type, x)
			}
		}
		slices.Sort(r.Values)
	}
	return out
}

func escapeText(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < ' ' || c > '~':
			fmt.Fprintf(&b, `\%03d`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// RecordRules is what decides about a record change besides the change itself.
type RecordRules struct {
	Scope   Scope
	Records []Record          // every zone as it is now, in the same spelling
	More    []string          // further zones besides the two of the site
	Held    map[string]string // names that something else in zonectl publishes, and what that is
	Writes  func(typ string) bool
	Public  bool            // the zones of the site are visible on the internet
	Open    map[string]bool // the same for further zones
	Policy  string          // the response policy zone of the site's resolver, if it has one
	Plain   bool            // the DNS provider takes no spaces or other special characters in names
	// Resolver is the address and port that the devices of this site ask. Servers
	// are the addresses of all DNS servers of the site.
	Resolver string
	Servers  []string
	// Homes names the authoritative servers of each zone, with their ports.
	Homes map[string][]string
	// Self lists where the resolver itself answers.
	Self []string
	// Own lists the forwarded zones that a change here has set.
	Own  map[string]bool
	DHCP DHCPServer
	// Unread says for a type of setting or a further zone why its present state is
	// unknown. Nothing there can change then.
	Unread map[string]string
	// in has reduced these rules to one further zone, or to all but these.
	only string
	left []string
}

// Known fails if a change needs a state that could not be read.
func (r RecordRules) Known(changes []SetChange) error {
	for _, c := range changes {
		if why := r.Unread[c.Type]; why != "" {
			return errors.New("the present settings of type " + c.Type + " are unknown: " + why)
		}
		if why := r.Unread[c.Zone]; why != "" {
			return errors.New("the zone " + c.Zone + " cannot be read now: " + why)
		}
		// What nobody reads any more looks as if it were gone.
		if Setting(c.Type) && !r.Writes(c.Type) {
			return errors.New("the site configuration does not let zonectl change settings of the type " + c.Type + " any more. Allow it again before you go on with this change")
		}
		if !Setting(c.Type) && !slices.Contains(r.zones(), c.Zone) || c.Type == PolicyType && c.Zone != r.Policy {
			return errors.New("the site configuration does not name the zone " + c.Zone + " any more. Add it again before you go on with this change")
		}
		if c.Type == DHCPType && len(r.DHCP.Apart) > 0 {
			return errors.New("the DHCP servers " + strings.Join(r.DHCP.Pair, " and ") + " have different settings for this subnet (" + strings.Join(r.DHCP.Apart, ", ") + "). Make them equal first")
		}
	}
	return nil
}

// During returns the rules for a change that is under way. What has reached only a
// part of the servers counts as still to do.
func (r RecordRules) During(c RecordChange) RecordRules {
	if c.Sent == nil {
		return r
	}
	if r.pairOnly(c) {
		r.DHCP.Apart = nil
	}
	for _, s := range c.Sets {
		if i := s.half(r.Records); i >= 0 {
			r.Records = slices.Clone(r.Records)
			if s.Before == nil {
				r.Records = slices.Delete(r.Records, i, i+1)
			} else {
				r.Records[i].Values = s.Before.Values
			}
		}
	}
	return r
}

// Left lists what is still to do of a change. In a DHCP pair, a setting is still to
// do as long as one of the servers lacks it, whichever that is.
func (r RecordRules) Left(c RecordChange) ([]SetChange, error) {
	left, err := Remaining(c.Sets, r.During(c).Records)
	if err != nil || c.Sent == nil || len(r.DHCP.Apart) == 0 || !r.pairOnly(c) {
		return left, err
	}
	out := []SetChange{}
	for _, s := range c.Sets {
		lacks := s.Type == DHCPType && slices.Contains(r.DHCP.Apart, strings.TrimSuffix(s.Name, "."+DHCPZone))
		if lacks || slices.ContainsFunc(left, func(x SetChange) bool { return x.Zone == s.Zone && x.key() == s.key() }) {
			out = append(out, s)
		}
	}
	return out, nil
}

// Partly says what a change has reached so far, if that is neither nothing nor all
// of one setting. It cannot be left like this.
func (r RecordRules) Partly(c RecordChange) string {
	if c.Sent == nil {
		return ""
	}
	if len(r.DHCP.Apart) > 0 && r.pairOnly(c) {
		return "One server of the DHCP pair has this change already"
	}
	for _, s := range c.Sets {
		if s.half(r.Records) >= 0 {
			return "The resolver asks the new servers for " + zoneText(s.Name) + " already, but as if they held the zone themselves"
		}
	}
	return ""
}

// pairOnly tells whether the servers of a DHCP pair differ in nothing but what
// this change sets. It reaches one of them after the other.
func (r RecordRules) pairOnly(c RecordChange) bool {
	return !slices.ContainsFunc(r.DHCP.Apart, func(name string) bool {
		return !slices.ContainsFunc(c.Sets, func(s SetChange) bool { return s.Type == DHCPType && s.Name == name+"."+DHCPZone })
	})
}

// zones lists the zones that these rules are about.
func (r RecordRules) zones() []string {
	if r.only != "" {
		return []string{r.only}
	}
	return append([]string{r.Scope.Zone, r.Scope.Reverse}, r.More...)
}

// zoneOf returns the closest zone that holds a name, or an empty text. The set
// that makes a zone below another one belongs to the upper one.
func (r RecordRules) zoneOf(name, typ string) string {
	best := ""
	for _, z := range r.zones() {
		if !dns.IsSubDomain(z, name) || dns.CountLabel(z) < dns.CountLabel(best) {
			continue
		}
		if z == name && (typ == "NS" || typ == "DS") && slices.ContainsFunc(r.zones(), func(up string) bool { return up != z && dns.IsSubDomain(up, z) }) {
			continue
		}
		best = z
	}
	return best
}

// in reduces the rules to what decides about one zone. The two zones of the site
// stay together with all settings. Two zones can hold sets of the same name, such
// as the name servers of a zone below another one, so a further zone stands alone.
func (r RecordRules) in(zone string) RecordRules {
	further := slices.Contains(r.More, zone)
	if !further && len(r.More) == 0 {
		return r
	}
	r.Records = slices.DeleteFunc(slices.Clone(r.Records), func(x Record) bool {
		if further {
			return x.Zone != zone
		}
		return slices.Contains(r.More, x.Zone)
	})
	if further {
		r.only, r.Public = zone, r.Open[zone]
	} else {
		r.left, r.More = r.More, nil
	}
	return r
}

// parts splits a change by the rules that decide about it, in the order in which
// a person wrote it.
func (r RecordRules) parts(changes []SetChange) (out [][]SetChange) {
	at := map[string]int{}
	for _, c := range changes {
		key := ""
		if slices.Contains(r.More, c.Zone) {
			key = c.Zone
		}
		i, known := at[key]
		if !known {
			i = len(out)
			at[key] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], c)
	}
	return out
}

type zoneSets map[string]map[string]*Record

func (z zoneSets) put(r *Record) {
	if z[r.Name] == nil {
		z[r.Name] = map[string]*Record{}
	}
	z[r.Name][r.Type] = r
}

func (z zoneSets) drop(c SetChange) {
	delete(z[c.Name], c.Type)
	if len(z[c.Name]) == 0 {
		delete(z, c.Name)
	}
}

func (r RecordRules) sets() zoneSets {
	z := zoneSets{}
	for i := range r.Records {
		x := r.Records[i]
		if old := z[x.Name][x.Type]; old != nil {
			// Several routing variants of one set.
			x.Policy = cmp.Or(x.Policy, old.Policy, "several variants")
		}
		z.put(&x)
	}
	return z
}

// ErrNoChange means that the zones are as the sheet wants them.
var ErrNoChange = errors.New("this sheet changes nothing")

// Changes works out which sets a sheet changes and checks the result.
func (r RecordRules) Changes(steps []RecordStep) ([]SetChange, []string, error) {
	read := map[string]zoneSets{}
	now := func(zone string) zoneSets {
		if read[zone] == nil {
			read[zone] = r.in(zone).sets()
		}
		return read[zone]
	}
	type wish struct {
		SetChange
		line    int
		ttl     *uint32
		whole   bool // the lines name the complete set
		add     []string
		remove  []string
		deleted bool
	}
	wishes := map[string]*wish{}
	var order []string
	for _, s := range steps {
		fail := func(err error) error { return fmt.Errorf("line %d: %w", s.Line, err) }
		var err error
		if s.Type, err = recordType(s.Type); err != nil {
			return nil, nil, fail(err)
		}
		zone, name, err := r.owner(s.Name, s.Type)
		if err != nil {
			return nil, nil, fail(err)
		}
		if !r.Writes(s.Type) {
			why := "zonectl cannot write " + s.Type + " records at this DNS provider"
			switch s.Type {
			case ForwardType:
				why = "zonectl may not change forwarding at this resolver. An operator can allow it with Forwarding in the site configuration"
			case DHCPType:
				why = "zonectl cannot change the settings of this DHCP server"
			}
			return nil, nil, fail(errors.New(why))
		}
		if err = r.Known([]SetChange{{Zone: zone, Type: s.Type}}); err != nil {
			return nil, nil, fail(err)
		}
		if r.Plain && strings.Contains(name, `\`) {
			return nil, nil, fail(errors.New(oneDot("this DNS provider takes no spaces or special characters in the name " + Readable(name) + ". Use a hyphen instead")))
		}
		value := ""
		if s.Action != "delete" {
			if value, err = recordValue(name, s.Type, s.Value); err != nil {
				return nil, nil, fail(err)
			}
		}
		key := name + " " + s.Type
		w := wishes[key]
		if w == nil {
			w = &wish{SetChange: SetChange{Zone: zone, Name: name, Type: s.Type}, line: s.Line, whole: s.Action == "set", deleted: s.Action == "delete"}
			wishes[key] = w
			order = append(order, key)
		} else if w.deleted || s.Action == "delete" || w.whole != (s.Action == "set") {
			return nil, nil, fail(errors.New("the lines for " + name + " " + s.Type + " contradict each other. Use set in all of them, or add and remove"))
		}
		if s.TTL != nil {
			if *s.TTL < 1 || *s.TTL > longestTTL || w.ttl != nil && *w.ttl != *s.TTL {
				return nil, nil, fail(errors.New("a set has one lifetime, from 1 second to 7 days"))
			}
			w.ttl = s.TTL
		}
		list := &w.add
		if s.Action == "remove" {
			list = &w.remove
		}
		if value != "" && !slices.Contains(*list, value) {
			*list = append(*list, value)
		}
	}
	var out []SetChange
	for _, key := range order {
		w := wishes[key]
		old := now(w.Zone)[w.Name][w.Type]
		c := w.SetChange
		if old != nil {
			c.Before = &SetState{old.TTL, slices.Clone(old.Values)}
		}
		after := SetState{TTL: newRecordTTL}
		switch {
		case w.deleted && old == nil && w.Type == DHCPType:
			return nil, nil, fmt.Errorf("line %d: the subnet has no %s of its own", w.line, Shown(w.Name, w.Type, ""))
		case w.deleted && old == nil:
			return nil, nil, fmt.Errorf("line %d: there is no %s", w.line, c.Label())
		case w.deleted:
		case c.anOption():
			var had []string
			if old != nil {
				had = old.Values
			}
			var err error
			if after.Values, err = optionSet(w.Name, had, w.add, w.remove, w.whole); err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", w.line, err)
			}
		case w.whole:
			after.Values = w.add
		default:
			if old != nil {
				after.Values = slices.Clone(old.Values)
			}
			for _, v := range w.remove {
				if !slices.Contains(after.Values, v) {
					return nil, nil, fmt.Errorf("line %d: %s does not have the value %s", w.line, c.Label(), v)
				}
				after.Values = slices.DeleteFunc(after.Values, func(x string) bool { return x == v })
			}
			for _, v := range w.add {
				if !slices.Contains(after.Values, v) {
					after.Values = append(after.Values, v)
				}
			}
		}
		if old != nil {
			after.TTL = old.TTL
		}
		if w.ttl != nil {
			after.TTL = *w.ttl
		}
		if Setting(w.Type) && w.Type != PolicyType {
			after.TTL = 0 // This is no DNS answer.
		}
		// The server does not tell a time that equals the general one from none.
		if name := Shown(w.Name, w.Type, ""); w.Type == DHCPType && DHCPTimes[name] != "" && slices.Equal(after.Values, []string{r.DHCP.General[name]}) {
			after.Values = nil
		}
		slices.Sort(after.Values)
		if len(after.Values) > maxSetValues || len(strings.Join(after.Values, "")) > maxSetBytes {
			return nil, nil, fmt.Errorf("line %d: one set holds up to %d values and %d bytes", w.line, maxSetValues, maxSetBytes)
		}
		if len(after.Values) > 0 {
			c.After = &after
		}
		if c.Before == nil && c.After == nil || c.Before != nil && c.After != nil && c.Before.TTL == c.After.TTL && slices.Equal(c.Before.Values, c.After.Values) {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil, ErrNoChange
	}
	notes, err := r.Check(out)
	return out, notes, err
}

// Sentence begins a message with a capital letter and ends it with a full stop.
// A DNS name at the beginning stays as it is, and so does the name zonectl.
func Sentence(s string) string {
	// A full name already ends with a dot.
	if s = strings.TrimSuffix(strings.ReplaceAll(s, ".. ", ". "), "."); s == "" {
		return ""
	}
	if first, _, _ := strings.Cut(s, " "); first != "zonectl" && !strings.Contains(strings.Trim(first, ".,:"), ".") {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s + "."
}

// oneDot ends a sentence once, even if a full name with its own dot comes last.
func oneDot(s string) string { return strings.ReplaceAll(s, "..", ".") }

func some5(list []string) string {
	slices.Sort(list)
	list = slices.Compact(list)
	if len(list) <= namedInMessage {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:namedInMessage], ", ") + fmt.Sprintf(" and %d others", len(list)-namedInMessage)
}

// points returns the names that a set leads to.
func points(r *Record) []string {
	if r == nil || !slices.Contains([]string{"CNAME", "DNAME", "NS", "PTR", "MX", "SRV"}, r.Type) {
		return nil
	}
	var out []string
	for _, v := range r.Values {
		if r.Type == "MX" || r.Type == "SRV" {
			v = v[strings.LastIndexAny(v, " \t")+1:]
		}
		if v != "." && v != "" {
			out = append(out, CanonicalName(v))
		}
	}
	return out
}

func (z zoneSets) address(name string) bool { return z[name]["A"] != nil || z[name]["AAAA"] != nil }

// cut returns the delegation above a name, if there is one inside the zone.
func (z zoneSets) cut(zone, name string) string {
	for parts := labels(strings.TrimSuffix(name, ".")); len(parts) > 1; {
		parts = parts[1:]
		up := strings.Join(parts, ".") + "."
		if up == zone || !dns.IsSubDomain(zone, up) {
			return ""
		}
		if z[up]["NS"] != nil {
			return up
		}
	}
	return ""
}

// Check refuses changes that would break the zones, and lists what the person
// who approves should know. It looks at the zones as they would be afterwards.
func (r RecordRules) Check(changes []SetChange) ([]string, error) {
	if len(changes) > MaxRecordSets {
		return nil, fmt.Errorf("one change holds up to %d record sets", MaxRecordSets)
	}
	notes := []string{}
	leads, near := r.leads(changes), &around{r, changes, map[string]zoneSets{}}
	for _, part := range r.parts(changes) {
		more, err := r.in(part[0].Zone).check(part, leads, near)
		if err != nil {
			return nil, err
		}
		for _, text := range more {
			if !slices.Contains(notes, text) {
				notes = append(notes, text)
			}
		}
	}
	return notes, nil
}

// around looks at every zone of the site as a change leaves it.
type around struct {
	rules   RecordRules
	changes []SetChange
	read    map[string]zoneSets
}

func (a *around) zone(name string) zoneSets {
	if a.read[name] == nil {
		a.read[name] = a.rules.in(name).after(a.changes)
	}
	return a.read[name]
}

// at returns the closest zone that holds a name, with its sets. It returns nothing
// for a name of others and for a zone that could not be read.
func (a *around) at(name string) (string, zoneSets) {
	zone := a.rules.zoneOf(name, "")
	if zone == "" || a.rules.Unread[zone] != "" {
		return "", nil
	}
	return zone, a.zone(zone)
}

// Blind names the zones in which nobody could look for records that lead to a name
// which a change takes away. It is no part of what is approved, because a zone can
// be silent for a moment only.
func (r RecordRules) Blind(changes []SetChange) string {
	if !slices.ContainsFunc(changes, func(c SetChange) bool { return !Setting(c.Type) && (c.After == nil || c.Type == "CNAME") }) {
		return ""
	}
	var silent []string
	for _, zone := range r.More {
		if r.Unread[zone] != "" {
			silent = append(silent, zone)
		}
	}
	if len(silent) == 0 {
		return ""
	}
	return "Records that lead to these names could stand in " + some5(silent) + ", which cannot be read now."
}

// leads maps each name to the sets of any zone that lead to it after a change.
func (r RecordRules) leads(changes []SetChange) map[string][]string {
	out := map[string][]string{}
	add := func(z zoneSets) {
		for name, sets := range z {
			for _, set := range sets {
				for _, t := range points(set) {
					out[t] = append(out[t], name+" "+set.Type)
				}
			}
		}
	}
	add(r.in(r.Scope.Zone).after(changes))
	for _, zone := range r.More {
		add(r.in(zone).after(changes))
	}
	for t, list := range out {
		slices.Sort(list) // The same change always gets the same answer.
		out[t] = slices.Compact(list)
	}
	return out
}

func (r RecordRules) check(changes []SetChange, pointed map[string][]string, near *around) ([]string, error) {
	changes, others := slices.Clone(changes), slices.DeleteFunc(slices.Clone(changes), func(c SetChange) bool { return !Setting(c.Type) })
	changes = slices.DeleteFunc(changes, func(c SetChange) bool { return Setting(c.Type) })
	before, z := r.sets(), r.sets()
	notes := []string{}
	note := func(format string, args ...any) {
		if s := oneDot(fmt.Sprintf(format, args...)); !slices.Contains(notes, s) {
			notes = append(notes, s)
		}
	}
	touched := []string{}
	for _, c := range changes {
		old := before[c.Name][c.Type]
		switch {
		case c.Name == c.Zone && c.Type == "NS":
			return nil, errors.New("the name servers of " + c.Zone + " itself change at the DNS provider, together with the parent zone")
		case r.Held[c.Name] != "":
			return nil, errors.New(c.Name + " belongs to " + r.Held[c.Name] + ". Change it there instead")
		case before[c.Name]["DHCID"] != nil:
			return nil, errors.New("the DHCP server keeps " + c.Name + " up to date. A change here would be overwritten")
		case old != nil && old.Policy != "":
			return nil, errors.New("the DNS provider answers " + c.Label() + " by its own rules: " + old.Policy + ". Change it there")
		case old != nil && (old.HasComments || len(old.Disabled) > 0):
			return nil, errors.New(c.Label() + " has comments or disabled values at the DNS provider, which would be lost. Change it there")
		}
		if c.After != nil {
			z.put(&Record{Zone: c.Zone, Name: c.Name, Type: c.Type, TTL: c.After.TTL, Values: c.After.Values})
		} else {
			z.drop(c)
		}
		if !slices.Contains(touched, c.Name) {
			touched = append(touched, c.Name)
		}
		if shown := Readable(c.Name); shown != c.Name {
			note("%s is stored as %s.", shown, c.Name)
		}
	}
	for _, c := range changes {
		if err := r.checkSet(c, z, near, note); err != nil {
			return nil, err
		}
		near.glue(c, note)
	}
	for _, name := range touched {
		if err := r.checkName(name, before, z, pointed, near, note); err != nil {
			return nil, err
		}
	}
	var rules []Record
	is := r.after(others)
	for _, sets := range is {
		if x := sets[PolicyType]; x != nil {
			rules = append(rules, *x)
		}
	}
	var dhcp []SetChange
	for _, c := range others {
		old := before[c.Name][c.Type]
		var err error
		switch {
		case old != nil && old.Policy != "" && c.Type == DHCPType:
			err = errors.New("zonectl cannot change " + Shown(c.Name, c.Type, "") + ": " + old.Policy + ". Change it in the configuration of the DHCP server")
		case old != nil && old.Policy != "":
			err = errors.New(Readable(c.Name) + " is " + old.Policy + ". Change it at the DNS provider")
		case old != nil && (old.HasComments || len(old.Disabled) > 0):
			err = errors.New(c.Label() + " has comments or disabled values at the DNS provider, which would be lost. Change it there")
		case c.Type == AccessType:
			err = r.checkAccess(c, note)
		case c.Type == ForwardType:
			err = r.checkForward(c, is, near.rules.zones(), note)
		case c.Type == DHCPType:
			dhcp = append(dhcp, c)
		default:
			err = r.checkPolicy(c, rules, note)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(dhcp) > 0 {
		if err := r.checkDHCP(dhcp, note); err != nil {
			return nil, err
		}
	}
	return notes, nil
}

// glue tells about a copy of an address in the zone above. It leads there to a name
// server, and zonectl writes a name only into its closest zone.
func (a *around) glue(c SetChange, note func(string, ...any)) {
	if c.Type != "A" && c.Type != "AAAA" {
		return
	}
	for _, up := range a.rules.zones() {
		if up == c.Zone || !dns.IsSubDomain(up, c.Name) || a.rules.Unread[up] != "" {
			continue
		}
		if set := a.zone(up)[c.Name][c.Type]; set != nil && (c.After == nil || !slices.Equal(set.Values, c.After.Values)) {
			note("%s keeps its own copy of the address of %s, %s. zonectl does not change it there. Compare it at the DNS provider.", up, c.Name, strings.Join(set.Values, ", "))
		}
	}
}

func (r RecordRules) checkSet(c SetChange, z zoneSets, near *around, note func(string, ...any)) error {
	if c.Before != nil {
		note("Caches can keep the old answer for %s for up to %s.", c.Label(), seconds(int64(c.Before.TTL)))
	}
	if c.Type == "DS" && c.After == nil {
		note("Resolvers will no longer check the signatures of %s.", c.Name)
	}
	if c.After == nil {
		return nil
	}
	set := z[c.Name][c.Type]
	if c.Before == nil {
		if soa := z[c.Zone]["SOA"]; soa != nil && len(soa.Values) == 1 {
			if f := strings.Fields(soa.Values[0]); len(f) == 7 {
				if least, err := strconv.ParseInt(f[6], 10, 64); err == nil {
					note("Someone who asked for %s before can go without an answer for up to %s more.", c.Label(), seconds(min(least, int64(soa.TTL))))
				}
			}
		}
	}
	if (c.Type == "CNAME" || c.Type == "DNAME") && len(c.After.Values) != 1 {
		return errors.New(c.Label() + " can have only one value")
	}
	if c.After.TTL > 86400 {
		note("%s lives for %s. A mistake would stay in caches that long.", c.Label(), seconds(int64(c.After.TTL)))
	}
	for _, t := range points(set) {
		if c.Type == "CNAME" {
			if t == c.Name {
				return errors.New(c.Name + " cannot be an alias of itself")
			}
			alias := func(name string) []string { _, sets := near.at(name); return points(sets[name]["CNAME"]) }
			at, seen := t, []string{c.Name}
			for next := alias(at); len(next) > 0; next = alias(at) {
				if slices.Contains(seen, at) {
					return errors.New(c.Name + " would become part of a circle of aliases: " + strings.Join(append(seen, at), ", "))
				}
				seen, at = append(seen, at), next[0]
			}
			if slices.Contains(seen, at) {
				return errors.New(c.Name + " would become part of a circle of aliases: " + strings.Join(append(seen, at), ", "))
			}
			if len(seen) > 2 {
				note("%s leads to its address through %d aliases.", c.Name, len(seen))
			}
		}
		// The goal can stand in another zone of this site.
		zone, there := near.at(t)
		if zone == "" || c.Type == "PTR" || c.Type == "DNAME" || there.cut(zone, t) != "" || there[t]["NS"] != nil && t != zone && c.Type != "NS" {
			continue
		}
		switch {
		case c.Type == "CNAME":
			if len(there[t]) == 0 && wildcard(there, zone, t) == "" {
				note("%s points to %s, which does not exist.", c.Label(), t)
			}
		case there[t]["CNAME"] != nil:
			return fmt.Errorf("%s points to %s, which is an alias. Point it to the real name", c.Label(), t)
		case !there.address(t) && wildcard(there, zone, t) == "":
			note("%s points to %s, which has no address.", c.Label(), t)
		}
	}
	for _, v := range c.After.Values {
		if ip, err := netip.ParseAddr(v); err == nil && r.Public && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			note("%s shows the private address %s in a zone that everyone can read.", c.Name, ip)
		}
	}
	return nil
}

// wildcard returns the wildcard that answers for a name without records.
func wildcard(z zoneSets, zone, name string) string {
	if len(z[name]) > 0 {
		return ""
	}
	for parts := labels(strings.TrimSuffix(name, ".")); len(parts) > 1; {
		parts = parts[1:]
		up := strings.Join(parts, ".") + "."
		if z["*."+up] != nil {
			return "*." + up
		}
		if up == zone || len(z[up]) > 0 {
			return ""
		}
	}
	return ""
}

func (r RecordRules) checkName(name string, before, z zoneSets, pointed map[string][]string, near *around, note func(string, ...any)) error {
	zone := r.zoneOf(name, "")
	var types []string
	for t := range z[name] {
		if !slices.Contains(signerTypes, t) {
			types = append(types, t)
		}
	}
	slices.Sort(types)
	if slices.Contains(types, "CNAME") {
		if name == zone {
			return errors.New("the zone itself cannot be an alias. Use address records there")
		}
		if len(types) > 1 {
			return fmt.Errorf("%s would have an alias beside other records (%s). An alias must stand alone", name, strings.Join(types, ", "))
		}
		if before[name]["CNAME"] == nil {
			for _, u := range pointed[name] {
				if strings.HasSuffix(u, " MX") || strings.HasSuffix(u, " NS") || strings.HasSuffix(u, " SRV") {
					return fmt.Errorf("%s points to %s, so that name cannot become an alias", u, name)
				}
			}
		}
	}
	up := z.cut(zone, name)
	if up != "" && len(types) > 0 {
		glue := slices.Contains(points(z[up]["NS"]), name)
		for _, t := range types {
			if !glue || t != "A" && t != "AAAA" {
				return fmt.Errorf("%s is delegated to other name servers, so %s %s belongs into that zone", up, name, t)
			}
		}
	}
	for parts := labels(strings.TrimSuffix(name, ".")); len(parts) > 1 && len(types) > 0; {
		parts = parts[1:]
		if above := strings.Join(parts, ".") + "."; z[above]["DNAME"] != nil {
			return errors.New(above + " redirects everything below it, so " + name + " would never be answered")
		}
	}
	if z[name]["DS"] != nil && z[name]["NS"] == nil {
		return errors.New("a DS record belongs to a delegation, and " + name + " is none")
	}
	below := func(also func(name, typ string) bool) (list []string) {
		for other, sets := range z {
			if other == name || !dns.IsSubDomain(name, other) {
				continue
			}
			for t := range sets {
				if !slices.Contains(signerTypes, t) && !also(other, t) {
					list = append(list, other)
				}
			}
		}
		return list
	}
	if ns := z[name]["NS"]; ns != nil && name != zone {
		hosts := points(ns)
		for _, t := range types {
			if t != "NS" && t != "DS" {
				return fmt.Errorf("%s would be delegated, so its own %s record would no longer be answered. Remove it in the same change", name, t)
			}
		}
		// What this zone still has of a lower zone of this site is answered from there.
		lower := func(other string) bool { child, _ := near.at(other); return child != "" && child != zone }
		if hidden := below(func(other, t string) bool {
			return slices.Contains(hosts, other) && (t == "A" || t == "AAAA") || lower(other)
		}); len(hidden) > 0 {
			return fmt.Errorf("%s would be delegated, and these names below it would no longer be answered: %s", name, some5(hidden))
		}
		for host := range r.Held {
			if host != name && dns.IsSubDomain(name, host) {
				return fmt.Errorf("the device %s uses a name below %s", host, name)
			}
		}
		for _, h := range hosts {
			if !dns.IsSubDomain(name, h) || z.address(h) {
				continue
			}
			child, there := near.at(h)
			switch {
			case child == "" || child == zone:
				return fmt.Errorf("the name server %s is inside %s, so nobody could find it. Add its address in the same change", h, name)
			case !there.address(h):
				return fmt.Errorf("the name server %s has no address in %s. Add it in the same change", h, child)
			case !slices.Equal(near.rules.Homes[child], near.rules.Homes[zone]):
				return fmt.Errorf("the name server %s is inside %s, which other servers answer. So %s needs its address as well, and zonectl writes this name only into %s. Add it to %s at the DNS provider first, or name a server outside", h, name, zone, child, zone)
			}
			// The same servers answer both zones, so nobody has to find this one first.
		}
		if before[name]["NS"] == nil {
			note("Everything below %s will be answered by %s only. Check that they serve that zone before you approve.", name, some5(hosts))
		}
	}
	if z[name]["DNAME"] != nil {
		for host := range r.Held {
			if host != name && dns.IsSubDomain(name, host) {
				return fmt.Errorf("the device %s uses a name below %s", host, name)
			}
		}
		if hidden := below(func(string, string) bool { return false }); len(hidden) > 0 {
			return fmt.Errorf("%s would redirect everything below it, and these names would no longer be answered: %s", name, some5(hidden))
		}
	}
	if strings.HasPrefix(name, "*.") && before[name] == nil && len(types) > 0 {
		note("%s answers for every name below %s that has no record of its own. Misspelled names will then exist, and no device can be requested there.", name, name[2:])
	}
	// Names that lead here lose their goal with the last record or address.
	gone := len(types) == 0 && len(before[name]) > 0
	lost := before.address(name) && !z.address(name) && z[name]["CNAME"] == nil
	if users := slices.Clone(pointed[name]); len(users) > 0 && (gone || lost) {
		for _, u := range users {
			if owner, isNS := strings.CutSuffix(u, " NS"); isNS && dns.IsSubDomain(zone, name) {
				return fmt.Errorf("%s is a name server of %s and needs its address", name, owner)
			}
		}
		note("These records still point to %s: %s.", name, some5(users))
	}
	return nil
}

// Remaining compares the zones with an approved change. It returns the sets
// that are still as before. A set in any third state stops the change.
func Remaining(changes []SetChange, records []Record) ([]SetChange, error) {
	read := map[string]zoneSets{}
	left := []SetChange{}
	for _, c := range changes {
		z := read[c.Zone]
		if z == nil {
			z = RecordRules{Records: slices.DeleteFunc(slices.Clone(records), func(x Record) bool { return x.Zone != c.Zone })}.sets()
			read[c.Zone] = z
		}
		set := z[c.Name][c.Type]
		is := func(want *SetState) bool {
			if want == nil || set == nil {
				return want == nil && set == nil
			}
			return set.Policy == "" && !set.HasComments && len(set.Disabled) == 0 && set.TTL == want.TTL && slices.Equal(set.Values, want.Values)
		}
		switch {
		case is(c.After):
		case is(c.Before):
			left = append(left, c)
		default:
			return nil, errors.New("someone else changed " + c.Label() + " meanwhile. Nothing was overwritten. Ask for a new change")
		}
	}
	return left, nil
}

// Arrived lists the sets that are as the change wants them.
func Arrived(changes []SetChange, records []Record) []string {
	out := []string{}
	for _, c := range changes {
		if left, err := Remaining([]SetChange{c}, records); err == nil && len(left) == 0 {
			out = append(out, c.Label())
		}
	}
	return out
}

// NameServers lists the hosts to which the zone of a DS set is delegated after a
// change, with the addresses that the zone above it knows.
func (r RecordRules) NameServers(changes []SetChange, ds SetChange) (hosts []string, known map[string][]string) {
	z := r.in(ds.Zone).after(changes)
	known = map[string][]string{}
	for _, h := range points(z[ds.Name]["NS"]) {
		hosts = append(hosts, h)
		for _, typ := range []string{"A", "AAAA"} {
			if set := z[h][typ]; set != nil {
				known[h] = append(known[h], set.Values...)
			}
		}
	}
	return hosts, known
}

// after returns the zones as a change leaves them.
func (r RecordRules) after(changes []SetChange) zoneSets {
	z := r.sets()
	for _, c := range changes {
		switch {
		case r.only != "" && c.Zone != r.only, slices.Contains(r.left, c.Zone):
		case c.After == nil:
			z.drop(c)
		default:
			z.put(&Record{Zone: c.Zone, Name: c.Name, Type: c.Type, TTL: c.After.TTL, Values: c.After.Values})
		}
	}
	return z
}

// Expected returns the changes as a server answers them. A removed set can
// still have an answer from a wildcard.
func (r RecordRules) Expected(changes []SetChange) []SetChange {
	read := map[string]zoneSets{}
	out := slices.Clone(changes)
	for i, c := range out {
		if c.After != nil {
			continue
		}
		z := read[c.Zone]
		if z == nil {
			z = r.in(c.Zone).after(changes)
			read[c.Zone] = z
		}
		if set := z[wildcard(z, c.Zone, c.Name)][c.Type]; set != nil {
			out[i].After = &SetState{set.TTL, set.Values}
		}
	}
	return out
}

// Negative returns how long caches keep a missing answer of each zone.
func (r RecordRules) Negative() map[string]uint32 {
	out := map[string]uint32{}
	for _, x := range r.Records {
		if x.Type == "SOA" && x.Name == x.Zone && len(x.Values) == 1 {
			if f := strings.Fields(x.Values[0]); len(f) == 7 {
				if n, err := strconv.ParseUint(f[6], 10, 32); err == nil {
					out[x.Zone] = min(uint32(n), x.TTL)
				}
			}
		}
	}
	return out
}

// Keeper names who decides about a set, if a record change cannot.
func (r RecordRules) Keeper(x Record, all map[string]bool) string {
	switch {
	case r.Held[x.Name] != "":
		return r.Held[x.Name]
	case x.Policy != "" && x.Type == DHCPType:
		return "the configuration of the DHCP server: " + x.Policy
	case x.Type == DHCPType:
		return r.DHCP.Fixed
	case x.Policy != "":
		return "a rule of the DNS provider: " + x.Policy
	case x.Type == ForwardType && !r.Own[x.Name]:
		return "the configuration of the resolver"
	case x.HasComments || len(x.Disabled) > 0:
		return "the DNS provider, because of comments or disabled values"
	case slices.Contains(signerTypes, x.Type):
		return "the service that signs the zone"
	case x.Type == "SOA":
		return "the DNS server"
	case x.Type == "NS" && x.Name == x.Zone:
		return "the DNS provider and the parent zone"
	case x.Type == "DHCID" || all[x.Name]:
		return "the DHCP server"
	}
	return ""
}

// Dynamic lists the names that a DHCP server keeps up to date.
func (r RecordRules) Dynamic() map[string]bool {
	out := map[string]bool{}
	for _, x := range r.Records {
		if x.Type == "DHCID" {
			out[x.Name] = true
		}
	}
	return out
}

// Reverse returns the change that takes this one back.
func Reverse(changes []SetChange) []SetChange {
	out := []SetChange{}
	for _, c := range slices.Backward(changes) {
		c.Before, c.After = c.After, c.Before
		out = append(out, c)
	}
	return out
}

// RecordChange is one request with its state, rebuilt from its events.
type RecordChange struct {
	ID, Revision, Reason string
	// State is proposed, approved, publishing, refused, published, verified,
	// replaced or cancelled.
	State               string
	Requester, Approver string
	Proposed            time.Time
	Sheet               string // identifies a repeated request
	Undoes              string `json:",omitempty"` // the change that this one takes back
	// Until is when zonectl takes the change back by itself, as it was approved.
	Until *time.Time `json:",omitempty"`
	// Ends names the change whose approved end this is. No person asks for it.
	Ends string `json:",omitempty"`
	// Prolongs names an earlier change whose end this one replaces.
	Prolongs string `json:",omitempty"`
	Sets     []SetChange
	Notes    []string // what the change means for the zones
	Views    []string // what else to know. It can change without making the request stale
	// Published is when the DNS server had every set. Caches can hold older
	// answers until CacheUntil.
	Published  *time.Time `json:",omitempty"`
	CacheUntil *time.Time `json:",omitempty"`
	Answer     string     `json:",omitempty"` // why it was cancelled or refused
	Sent       *time.Time `json:",omitempty"` // the last write
	By         string     `json:",omitempty"` // the later change that replaced this one before every server had confirmed it
	Already    []string   `json:",omitempty"` // rules whose effect a client saw before they were published
	Stays      []string   `json:",omitempty"` // published sets of a change that was left unfinished
}

// Seal fixes everything that an approver decides about.
func (c RecordChange) Seal() string {
	return Fingerprint([]any{c.ID, c.Requester, c.Reason, c.Sheet, c.Undoes, c.Until, c.Ends, c.Prolongs, c.Sets, c.Notes, c.Views})
}

// Live tells whether the change reached the DNS server.
func (c RecordChange) Live() bool {
	return c.State == "published" || c.State == "verified" || c.State == "replaced"
}

// Closed tells whether nobody has to do anything about the change any more.
func (c RecordChange) Closed() bool {
	return c.State == "verified" || c.State == "replaced" || c.State == "cancelled"
}

// End returns the change that takes this one back at its approved time.
func (c RecordChange) End() RecordChange {
	end := RecordChange{ID: c.ID + EndMark, Ends: c.ID, Undoes: c.ID, Requester: c.Requester, Reason: "Approved end of " + c.ID, Sets: Reverse(c.Sets), Notes: []string{}, Views: []string{}}
	end.Revision = end.Seal()
	return end
}

// EndMark makes the ID of an end. People cannot use it in their own IDs.
const EndMark = ".end"

// Temporary lists the live changes that zonectl will take back.
func Temporary(changes []RecordChange) []RecordChange {
	settled := map[string]bool{}
	for _, c := range changes {
		if c.Ends != "" || c.Undoes != "" && c.Live() {
			settled[c.Undoes] = true
		}
		if c.Prolongs != "" && c.Live() {
			settled[c.Prolongs] = true
		}
	}
	var out []RecordChange
	for _, c := range changes {
		if c.Until != nil && c.Live() && !settled[c.ID] {
			out = append(out, c)
		}
	}
	return out
}

// Ended lists the changes that need nothing more, neither from a person nor at
// an approved end. The text names a later change that ended one early.
func Ended(changes []RecordChange) map[string]string {
	waits := map[string]bool{}
	for _, c := range Temporary(changes) {
		waits[c.ID] = true
	}
	for _, c := range changes {
		if c.Ends != "" && !c.Closed() {
			waits[c.Ends] = true
		}
	}
	out := map[string]string{}
	for _, c := range changes {
		if c.Ends != "" || !c.Closed() || waits[c.ID] {
			continue
		}
		out[c.ID] = ""
		if c.State == "replaced" {
			out[c.ID] = "Replaced by " + c.By + "."
		}
	}
	for _, c := range changes {
		for before, text := range map[string]string{c.Prolongs: "Prolonged by ", c.Undoes: "Taken back by "} {
			if _, ok := out[before]; ok && c.Ends == "" && c.Live() {
				out[before] = text + c.ID + "."
			}
		}
	}
	return out
}

// Prolonged finds the live temporary change that a sheet without any effect
// asks to keep for longer.
func (r RecordRules) Prolonged(steps []RecordStep, changes []RecordChange, now time.Time) (RecordChange, bool) {
	named := map[string]bool{}
	for _, s := range steps {
		typ, err := recordType(s.Type)
		if err != nil {
			return RecordChange{}, false
		}
		_, name, err := r.owner(s.Name, typ)
		if err != nil {
			return RecordChange{}, false
		}
		named[name+" "+typ] = true
	}
	for _, c := range slices.Backward(changes) {
		if c.Until == nil || !c.Live() || !now.Before(*c.Until) || len(named) != len(c.Sets) {
			continue
		}
		left, err := Remaining(c.Sets, r.Records)
		if err == nil && len(left) == 0 && !slices.ContainsFunc(c.Sets, func(x SetChange) bool { return !named[x.key()] }) {
			return c, true
		}
	}
	return RecordChange{}, false
}

// RecordEvents are the kinds of events that make up record changes.
var RecordEvents = []string{"record-proposed", "record-approved", "record-cancelled", "record-dispatch", "record-refused", "record-published", "record-verified"}

// RecordHistory rebuilds all record changes, oldest first.
func RecordHistory(events []WindowEvent) ([]RecordChange, error) {
	out := []RecordChange{}
	at := map[string]int{}
	for _, e := range events {
		var c RecordChange
		if json.Unmarshal(e.Body, &c) != nil || c.ID == "" {
			return nil, errors.New("unreadable record change")
		}
		i, known := at[c.ID]
		when := e.Occurred.UTC()
		if e.Kind == "record-proposed" {
			if known || c.Seal() != c.Revision {
				return nil, errors.New("a record change was stored twice or altered")
			}
			c.State, c.Proposed = "proposed", when
			if c.Ends != "" {
				// The approval of a temporary change covers its end, and only that.
				from, ok := at[c.Ends]
				if !ok || out[from].Until == nil || out[from].End().Revision != c.Revision {
					return nil, errors.New("a record change ends without an approval")
				}
				c.State, c.Approver = "approved", out[from].Approver
			}
			at[c.ID] = len(out)
			out = append(out, c)
			continue
		}
		if !known || out[i].Revision != c.Revision {
			return nil, errors.New("a step without its record change")
		}
		x := &out[i]
		from := map[string][]string{"record-approved": {"proposed"}, "record-cancelled": {"proposed", "approved", "refused", "publishing"}, "record-dispatch": {"approved", "publishing", "refused"},
			"record-refused": {"publishing"}, "record-published": {"approved", "publishing", "refused"}, "record-verified": {"published"}}[e.Kind]
		if !slices.Contains(from, x.State) {
			return nil, errors.New("a record change has its steps in the wrong order")
		}
		switch e.Kind {
		case "record-approved":
			x.State, x.Approver = "approved", e.Actor
		case "record-cancelled":
			x.State, x.Answer, x.Stays = "cancelled", c.Answer, c.Stays
		case "record-refused":
			x.State, x.Answer = "refused", c.Answer
		case "record-dispatch":
			if len(c.Already) > 0 {
				x.Already = c.Already
			}
			x.State, x.Answer, x.Sent = "publishing", "", &when
		case "record-published":
			x.State, x.Published, x.CacheUntil = "published", &when, c.CacheUntil
		case "record-verified":
			x.State = "verified"
		}
	}
	// Nobody can confirm a set that a later change has replaced.
	last := map[string]*RecordChange{}
	for i := range out {
		c := &out[i]
		if c.Published == nil {
			continue
		}
		for _, s := range c.Sets {
			if old := last[s.key()]; old == nil || c.Published.After(*old.Published) {
				last[s.key()] = c
			}
		}
	}
	for i := range out {
		c := &out[i]
		for _, s := range c.Sets {
			if by := last[s.key()]; c.State == "published" && by != c {
				c.State, c.By = "replaced", by.ID
			}
		}
	}
	return out, nil
}

// Longest returns the longest time for which a cache can hold an answer from
// before the change. negative is the lifetime of a missing answer in each zone.
func Longest(changes []SetChange, negative map[string]uint32) time.Duration {
	var ttl uint32
	for _, c := range changes {
		if c.Before != nil {
			ttl = max(ttl, c.Before.TTL)
		} else {
			ttl = max(ttl, negative[c.Zone])
		}
	}
	return time.Duration(ttl) * time.Second
}

// Counted lists the number of record changes in each state.
func Counted(changes []RecordChange) map[string]int {
	out := map[string]int{}
	for _, c := range changes {
		out[c.State]++
	}
	return out
}
