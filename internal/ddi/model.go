// SPDX-License-Identifier: BUSL-1.1

// Package ddi models operator intent independently of network observations.
package ddi

import (
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type Scope struct {
	Tenant, Site, Domain, View, Prefix, Zone, Reverse string
	SubnetID                                          int
}
type Assignment struct {
	Address, Name, Device, Owner string
	Tags                         string `json:",omitempty" db:"-"`
}

// Placeholders for reservations that name no MAC address, DUID or address. They
// are never equal to a real one.
const (
	OtherIdentifier = "other identifier"
	NoAddress       = "no address"
)

type Source struct {
	System, Location  string
	Observed, Expires time.Time
	Problem           string
}
type Record struct {
	HasComments      bool
	Zone, Name, Type string
	TTL              uint32
	Values, Disabled []string
	ManagedType      bool
	// Policy names a provider feature, such as an alias or a proxy, that
	// decides the answer. zonectl never changes such a set.
	Policy string `json:",omitempty"`
}
type Lease struct {
	Address, Device string
	Start, End      int64
	State           int
}
type ClientClass struct {
	Name    string
	Options map[string]string
}
type DHCP struct {
	DDNS   bool       `json:",omitempty"`
	HA     *KeaStatus `json:",omitempty"`
	Relays []string   `json:",omitempty"`
	// Shared names the Kea shared network of this subnet. Nearby lists the
	// reservations of the other subnets in it.
	Shared  string        `json:",omitempty"`
	Nearby  []Assignment  `json:",omitempty"`
	Classes []ClientClass `json:",omitempty"`
	// Restricts lists the settings that can keep Kea from serving a reserved
	// device as planned.
	Restricts                    []string `json:",omitempty"`
	Lifetime, Renew, Rebind      int
	Options                      map[string]string
	ConfigDigest, SettingsDigest string
	ReservationDigests           []string
	Prefix                       string
	Pools                        []string
	// Delegated lists the pools that hold prefixes for routers, not addresses.
	Delegated []string `json:",omitempty"`
	// Unread names settings of this subnet that zonectl does not show. An export
	// says that it lacks them.
	Unread       []string `json:",omitempty"`
	Reservations []Assignment
	Leases       []Lease
}
type Answer struct {
	NegativeTTL        *uint32 `json:",omitempty"`
	Server, Name, Type string
	Values             []string
	TTL                uint32
	Status             string
	Source             Source
}

// Authoritative zone sources. A snapshot with an empty DNS field came from PowerDNS.
const (
	PowerDNS   = "PowerDNS"
	BIND9      = "BIND 9"
	Route53    = "Route 53"
	AzureDNS   = "Azure DNS"
	GoogleDNS  = "Google Cloud DNS"
	Cloudflare = "Cloudflare"
	WindowsDNS = "Windows DNS"
)

// DHCP servers. A snapshot with an empty DHCPServer field came from Kea.
const (
	Kea         = "Kea"
	WindowsDHCP = "Windows DHCP"
)

type Snapshot struct {
	DNS         string       `json:",omitempty"`
	DHCPServer  string       `json:",omitempty"`
	ZoneUpdates bool         `json:",omitempty"`
	RecordTTL   uint32       `json:",omitempty"`
	IPAM        *IPAM        `json:",omitempty"`
	Peer        *KeaPeer     `json:",omitempty"`
	Replication *Replication `json:",omitempty"`
	Scope       Scope
	Plan        []Assignment
	Sources     []Source
	Records     []Record
	Network     DHCP
	Answers     []Answer
	// Sampled is set if only this many planned devices were looked up.
	Sampled int `json:",omitempty"`
	// InUse holds reverse names of addresses that planned devices use instead of
	// their own. They inform people. No approval or release depends on them.
	InUse []Answer `json:",omitempty"`
}
type Finding struct{ Address, Name, Source, Problem, Action string }

// ZoneSource names the authoritative system that supplied the zone records.
func (s Snapshot) ZoneSource() string {
	if s.DNS != "" {
		return s.DNS
	}
	return PowerDNS
}

// DHCPSource names the server that supplied the subnet, reservations and leases.
func (s Snapshot) DHCPSource() string {
	if s.DHCPServer != "" {
		return s.DHCPServer
	}
	return Kea
}

var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func Host(s string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if len(name) > 253 {
		return "", errors.New("long DNS name")
	}
	for _, part := range strings.Split(name, ".") {
		if !label.MatchString(part) {
			return "", errors.New("invalid ASCII hostname")
		}
	}
	return name + ".", nil
}
func MAC(s string) (string, error) {
	a, err := net.ParseMAC(s)
	if err != nil || len(a) != 6 || a[0]&1 != 0 || a.String() == "00:00:00:00:00:00" {
		return "", errors.New("invalid unicast MAC")
	}
	return a.String(), nil
}
func (s Scope) Validate() error {
	p, e := netip.ParsePrefix(s.Prefix)
	z, ze := Host(s.Zone)
	r, re := Host(s.Reverse)
	if s.Tenant == "" || s.Site == "" || s.Domain == "" || s.View == "" || s.SubnetID <= 0 || e != nil || p.Masked() != p || p.String() != s.Prefix || !managedSize(p) || ze != nil || re != nil || z != s.Zone || r != s.Reverse {
		return errors.New("require a named site, view, tenant, routing domain, subnet ID, canonical zones and an IPv4 prefix from /16 to /30 or a global or unique local IPv6 prefix from /48 to /124")
	}
	if !coversReverse(r, p) {
		return errors.New("reverse zone must contain the reverse name of every address in the prefix")
	}
	return nil
}

func managedSize(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() >= 16 && p.Bits() <= 30
	}
	return !p.Addr().Is4In6() && p.Addr().IsGlobalUnicast() && p.Bits() >= 48 && p.Bits() <= 124
}

// coversReverse accepts an in-addr.arpa zone on an octet boundary at or above
// the prefix, such as 2.0.192 for a /26 or 0.10 for a /22. For IPv6 it accepts
// an ip6.arpa zone on a digit boundary in the same way.
func coversReverse(zone string, p netip.Prefix) bool {
	if p.Addr().Is6() {
		labels, ok := strings.CutSuffix(zone, ".ip6.arpa.")
		digits := strings.Split(labels, ".")
		if !ok || len(digits)*4 > p.Bits() {
			return false
		}
		text := hex.EncodeToString(p.Addr().AsSlice())
		for i, d := range digits {
			if d != text[len(digits)-1-i:len(digits)-i] {
				return false
			}
		}
		return true
	}
	labels, ok := strings.CutSuffix(zone, ".in-addr.arpa.")
	octets := strings.Split(labels, ".")
	if !ok || len(octets)*8 > p.Bits() {
		return false
	}
	addr := p.Addr().As4()
	for i, o := range octets {
		if o != strconv.Itoa(int(addr[len(octets)-1-i])) {
			return false
		}
	}
	return true
}
func (s Scope) InZone(name string) bool { return strings.HasSuffix(name, "."+s.Zone) }
func (s Scope) CSV(reader io.Reader) ([]Assignment, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	src := csv.NewReader(reader)
	header, err := src.Read()
	fields := []string{"address", "name", "device", "owner"}
	tagged := slices.Equal(header, append(fields, "tags"))
	if err != nil || (!tagged && !slices.Equal(header, fields)) {
		return nil, errors.New("expected header address,name,device,owner with optional final tags column")
	}
	p := netip.MustParsePrefix(s.Prefix)
	var out []Assignment
	for line := 2; ; line++ {
		f, err := src.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid CSV record %d", line)
		}
		ip, ie := netip.ParseAddr(f[0])
		name, ne := Host(f[1])
		mac, me := s.Identifier(f[2])
		if ie != nil || !p.Contains(ip) || p.Addr() == ip || !p.Contains(ip.Next()) || ne != nil || !s.InZone(name) || me != nil || strings.TrimSpace(f[3]) == "" {
			return nil, fmt.Errorf("invalid or out-of-scope CSV record %d", line)
		}
		a := Assignment{Address: ip.String(), Name: name, Device: mac, Owner: strings.TrimSpace(unquoted(f[3]))}
		if tagged {
			tags := strings.Fields(strings.ToLower(f[4]))
			for _, tag := range tags {
				if len(tags) > 32 || !label.MatchString(tag) {
					return nil, fmt.Errorf("invalid tags at CSV record %d", line)
				}
			}
			slices.Sort(tags)
			a.Tags = strings.Join(slices.Compact(tags), " ")
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("empty plan is not availability evidence")
	}
	return out, nil
}
func (s Source) Fresh(now time.Time) bool {
	return s.Problem == "" && !s.Observed.IsZero() && !now.Before(s.Observed) && now.Before(s.Expires)
}

// reverseOf reports the reverse name of the address a device uses instead of
// its planned one.
func (s Snapshot) reverseOf(a Assignment, address string, now time.Time, add func(Assignment, string, string, string)) {
	name, _ := dns.ReverseAddr(address)
	for _, ans := range s.InUse {
		if ans.Name != name || ans.Type != "PTR" || !ans.Source.Fresh(now) {
			continue
		}
		got := strings.Join(ans.Values, ", ")
		if got == "" {
			got = "no name (" + ans.Status + ")"
		}
		add(a, ans.Server, "The reverse name of "+address+", which the device uses, is "+got, "Decide whether the plan or the device is right, then correct the other.")
	}
}

// Read returns when the last source of this snapshot answered. Sources answer
// one after another, so a saved snapshot must be judged at this time. At any
// earlier time some of its sources would seem to come from the future. If the
// read took so long that an early source expired, it still counts as expired.
func (s Snapshot) Read() time.Time {
	var last time.Time
	see := func(src Source) {
		if src.Observed.After(last) {
			last = src.Observed
		}
	}
	for _, src := range s.Sources {
		see(src)
	}
	for _, a := range append(slices.Clone(s.Answers), s.InUse...) {
		see(a.Source)
	}
	if s.IPAM != nil {
		see(s.IPAM.Source)
	}
	if s.Peer != nil {
		see(s.Peer.Source)
	}
	if s.Replication != nil {
		see(s.Replication.Source)
	}
	return last
}

// DeviceExclusion identifies a record that a device request leaves alone.
// A separate zone operation or an export may still support this record type.
func (s Snapshot) DeviceExclusion(r Record) (Finding, bool) {
	if r.ManagedType || r.Policy != "" {
		return Finding{}, false
	}
	return Finding{Name: r.Name, Source: s.ZoneSource(), Problem: r.Type + " is outside device changes",
		Action: "Retain this record in " + r.Zone}, true
}

// A lease lookup is independent of DNS. The subnet and lease list must
// each have one current observation from this site and view.
func (s Snapshot) currentDHCP(now time.Time) bool {
	if s.Network.Leases == nil || s.Scope.Prefix == "" || s.Network.Prefix != s.Scope.Prefix {
		return false
	}
	for _, suffix := range []string{" subnet", " leases"} {
		found := false
		for _, src := range s.Sources {
			if src.System != s.DHCPSource()+suffix {
				continue
			}
			if found || src.Location != s.Scope.Site+"/"+s.Scope.View || !src.Fresh(now) {
				return false
			}
			found = true
		}
		if !found {
			return false
		}
	}
	return true
}

func (s Snapshot) Findings(now time.Time) []Finding {
	out := []Finding{}
	add := func(a Assignment, src, msg, action string) {
		out = append(out, Finding{a.Address, a.Name, src, msg, action})
	}
	peerProblem := s.PeerProblem(now)
	leasesCurrent := peerProblem == "" && s.currentDHCP(now)
	if peerProblem != "" {
		add(Assignment{}, "Kea peer", peerProblem, "Check both control sockets and lease stores before reuse.")
	}
	if problem := s.ReplicaProblem(now); problem != "" {
		add(Assignment{}, "PowerDNS secondary", problem, "Check both authorities and the last transfer before any change.")
	}
	if len(s.Sources) == 0 {
		add(Assignment{}, "inventory", "No observations", "Connect the authorized sources. Do not allocate.")
	}
	for _, src := range s.Sources {
		if !src.Fresh(now) {
			add(Assignment{}, src.System, "Unavailable or expired. "+src.Problem, "Refresh to review current evidence. Device changes check live services again.")
		}
	}
	s.IPAM.findings(now, add)
	for _, r := range s.Records {
		if r.Policy != "" {
			add(Assignment{Name: r.Name}, s.ZoneSource(), r.Type+" is decided by a provider feature: "+r.Policy, "Check the answer from the intended network. Change it only at the provider.")
			continue
		}
		if f, excluded := s.DeviceExclusion(r); excluded {
			out = append(out, f)
		}
	}
	if s.Network.DDNS {
		add(Assignment{}, s.DHCPSource()+" DDNS", s.DHCPSource()+" has dynamic DNS enabled. Static device changes are blocked.", "Check the lease, forward record, reverse record and update service. Establish one writer before changing DNS.")
	}
	if len(s.Network.Classes) > 0 {
		add(Assignment{}, s.DHCPSource()+" subnet", "Client classes can add options for some devices.", "Confirm the actual options on a client.")
	}
	blocked := map[string]bool{}
	for i, d := range s.networks() {
		for _, r := range d.Restricts {
			if source := []string{s.DHCPSource() + " subnet", "Kea peer"}[i]; !blocked[r] {
				blocked[r] = true
				add(Assignment{}, source, r+". Device changes are blocked.", "A reserved device might not get its address. Change this at "+s.DHCPSource()+", or keep managing the subnet there.")
			}
		}
	}
	if len(s.Network.Relays) > 0 {
		add(Assignment{}, s.DHCPSource()+" subnet", "Clients reach this subnet through a relay.", s.DHCPSource()+" cannot show whether the relay works. Verify each change with a client on the far side of the relay.")
	}
	declined := map[string]bool{}
	decline := func(source string, leases []Lease, action string) {
		for _, l := range leases {
			if l.State == 1 && !declined[l.Address] {
				declined[l.Address] = true
				until := "and gives no end"
				if l.End < math.MaxUint32 {
					until = "until " + time.Unix(l.End, 0).UTC().Format(time.RFC3339)
				}
				add(Assignment{Address: l.Address}, source, "Client declined this address. "+s.DHCPSource()+" keeps it back "+until+".", action)
			}
		}
	}
	decline(s.DHCPSource()+" leases", s.Network.Leases, "Keep the address on hold. Investigate the conflicting device and confirm reclamation on all peers before reuse.")
	if s.Peer != nil {
		// While one peer is down, only the other one learns of a decline.
		decline("Kea peer", s.Peer.Network.Leases, "Only the peer knows this. Keep the address on hold until both servers show it.")
	}
	seen := map[string]bool{}
	x := s.index()
	complete := s.Complete(now)
	for _, a := range s.Plan {
		for _, k := range []string{a.Address, a.Name, a.Device} {
			if seen[k] {
				add(a, "CSV", "Duplicate "+k, "Resolve ownership in the address plan.")
			}
			seen[k] = true
		}
		rev, _ := dns.ReverseAddr(a.Address)
		for _, pair := range []struct{ name, typ, want string }{{a.Name, AddressType(a.Address), a.Address}, {rev, "PTR", a.Name}} {
			found := false
			for _, r := range x.names[pair.name] {
				if r.Type == pair.typ {
					found = true
					if len(r.Values) != 1 || r.Values[0] != pair.want {
						add(a, s.ZoneSource(), pair.typ+" differs: "+strings.Join(r.Values, ", "), "Review "+pair.name+" and intended "+pair.want+" with the zone owner.")
					}
				}
			}
			if to := x.alias(pair.name); to != "" {
				add(a, s.ZoneSource(), pair.name+" is an alias (CNAME) of "+to, "An address cannot stand beside it. Remove the alias or choose another name with its owner.")
			} else if !found {
				add(a, s.ZoneSource(), "No "+pair.typ+" observed", "Confirm coverage before proposing "+strings.TrimSuffix(pair.want, ".")+".")
			}
			for _, ans := range x.answers[[2]string{pair.name, pair.typ}] {
				if !ans.Source.Fresh(now) {
					add(a, ans.Server, "Answer unavailable or expired", "Repeat the lookup from "+ans.Source.Location+".")
				} else if problem, action := s.cacheAdvice(ans, now); problem != "" {
					add(a, ans.Server, problem, action)
				} else if ans.Status != "NOERROR" || len(ans.Values) != 1 || ans.Values[0] != pair.want {
					add(a, ans.Server, pair.typ+" "+ans.Status+" "+strings.Join(ans.Values, ", "), "Check publication and cache lifetime for "+strings.TrimSuffix(pair.want, ".")+".")
				}
			}
		}
		live := false
		for _, l := range x.about(a) {
			if l.End > now.Unix() || l.State == 1 {
				live = true
				if l.State == 1 {
					continue // Declines are reported once per lease, even outside the plan.
				}
				if l.Address != a.Address || l.Device != a.Device || l.State != 0 {
					if !leasesCurrent {
						add(a, s.DHCPSource(), "Unconfirmed lease conflict at "+l.Address, "Refresh the subnet and leases before acting.")
						continue
					}
					add(a, s.DHCPSource(), "Lease conflict at "+l.Address, "Confirm the client and wait for lease authority.")
					if l.Device == a.Device {
						s.reverseOf(a, l.Address, now, add)
					}
				}
			}
		}
		if !leasesCurrent {
			add(a, s.DHCPSource(), "Lease status unknown", "Refresh the subnet and leases. Do not infer availability from missing or expired evidence.")
		} else if !live {
			add(a, s.DHCPSource(), "No current lease observed", "Check client connectivity. Absence does not prove availability.")
		}
		for _, r := range slices.Concat(x.reservedAt[a.Address], x.kept[a.Device]) {
			if r.Address != a.Address || r.Device != a.Device {
				add(a, s.DHCPSource(), "Reservation differs at "+r.Address, "Review the identifier with the subnet owner.")
				if complete {
					if warning := s.reservedPTR(x, a, r); warning != "" {
						add(Assignment{Address: r.Address, Name: a.Name}, s.ZoneSource(), warning, "Confirm which address to keep before changing reverse DNS.")
					}
				}
			}
		}
	}
	return out
}
