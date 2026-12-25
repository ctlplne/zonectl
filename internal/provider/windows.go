// SPDX-License-Identifier: BUSL-1.1

package provider

// Read-only support for the DNS Server and DHCP Server roles of Windows Server.
// zonectl starts one fixed script over SSH as a restricted user and interprets
// what it prints. The property names come from Microsoft's class documentation.
// It ran in real PowerShell with imitated server commands (lab/windows-script),
// and never on a real Windows Server.

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/ssh"
	"zonectl/internal/ddi"
	"zonectl/internal/secret"
)

// Windows names the server, the roles to read there and how to sign in.
type Windows struct {
	Server, User, KeyFile, HostKey string
	DNS, DHCP                      bool
}

// WindowsScript is the program that an administrator installs on the server.
//
//go:embed windows/zonectl-read.ps1
var WindowsScript string

const (
	windowsCommand = `powershell.exe -NoProfile -NonInteractive -File "C:\Program Files\zonectl\zonectl-read.ps1"`
	noEnd          = math.MaxUint32 // the end of a lease that has none
)

var windowsUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@\\$-]{0,127}$`)

func (w Windows) validate(s ddi.Scope) error {
	_, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(w.HostKey))
	if !literalEndpoint(w.Server) || !windowsUser.MatchString(w.User) || !strings.HasPrefix(w.KeyFile, "/") || err != nil || len(bytes.TrimSpace(rest)) > 0 || !w.DNS && !w.DHCP {
		return errors.New("a Windows server needs a literal address with its SSH port, a user, an absolute private key file, the server's host key and DNS or DHCP turned on")
	}
	if s.V6() {
		return errors.New("Windows servers are read for IPv4 sites only")
	}
	return nil
}

type windowsRecord struct {
	Name, Type string
	TTL        uint32
	Stamp      int64
	Data       []string
}
type windowsZone struct {
	Name, Type                                 string
	Integrated, Signed, Paused, Shutdown, Wins bool
	Updates                                    string
	Scopes, Policies                           []string
	Records                                    []windowsRecord
}
type windowsOption struct {
	ID            int
	Policy, Class string
	Value         []string
}
type windowsScope struct {
	ID, Mask, First, Last, State, Superscope, Updates string
	Lease                                             int
	UsesPolicies, AllowList, DenyList                 bool
	Policies                                          []string
	Exclusions                                        [][2]string
	Reservations                                      []struct{ IP, Client, Name, Type string }
	Leases                                            []struct {
		IP, Client, Name, State string
		Ends                    int64
	}
	ServerOptions, ScopeOptions []windowsOption
	Failover                    *struct{ Name, Partner, Mode, State string }
}
type windowsReply struct {
	Format, System, Problem string
	Zones                   []windowsZone
	Scope                   *windowsScope
}

// read asks for the zones and the scope of this site in one session.
func (w Windows) read(ctx context.Context, s ddi.Scope, zones []string, scope bool) (windowsReply, error) {
	var out windowsReply
	args := ""
	if len(zones) > 0 {
		// Both names passed Host, so they hold letters, digits, dots and hyphens.
		plain := []string{}
		for _, z := range zones {
			plain = append(plain, strings.TrimSuffix(z, "."))
		}
		args += " -Zones " + strings.Join(plain, ",")
	}
	if scope {
		args += " -Scope " + netip.MustParsePrefix(s.Prefix).Addr().String()
	}
	raw, failed, err := w.run(ctx, windowsCommand+args)
	if err != nil {
		return out, err
	}
	if json.Unmarshal(raw, &out) != nil || out.Format != "zonectl.windows/1" {
		return out, errors.New("the Windows script did not answer as expected. Check that this version's script is installed")
	}
	if out.Problem != "" {
		return out, errors.New("the Windows script failed. " + shorten(out.Problem))
	}
	// A missing list must never read as an empty one. Without leases every
	// address would look free.
	x := out.Scope
	if failed || len(out.Zones) != len(zones) || (x != nil) != scope ||
		x != nil && (x.Exclusions == nil || x.Reservations == nil || x.Leases == nil || x.ServerOptions == nil || x.ScopeOptions == nil) ||
		slices.ContainsFunc(out.Zones, func(z windowsZone) bool { return z.Records == nil }) {
		return out, errors.New("incomplete answer from the Windows script")
	}
	return out, nil
}

// windowsView is one answer that serves every source of a site.
type windowsView struct {
	src   ddi.Source
	reply windowsReply
	err   error
}

func (c Config) windows(ctx context.Context) windowsView {
	v := windowsView{src: c.source("")}
	var zones []string
	if c.Windows.DNS {
		zones = []string{c.Scope.Zone, c.Scope.Reverse}
	}
	v.reply, v.err = c.Windows.read(ctx, c.Scope, zones, c.Windows.DHCP)
	return v
}

func (v windowsView) zone(name string) ([]ddi.Record, error) {
	if v.err != nil {
		return nil, v.err
	}
	for _, z := range v.reply.Zones {
		if dns.Fqdn(strings.ToLower(z.Name)) == name {
			return z.records(name)
		}
	}
	return nil, errors.New("the Windows script did not answer for this zone")
}

func (v windowsView) network(site ddi.Scope) (ddi.DHCP, error) {
	if v.err != nil {
		return ddi.DHCP{}, v.err
	}
	return v.reply.Scope.network(site)
}

func (v windowsView) leases(site ddi.Scope) ([]ddi.Lease, error) {
	if v.err != nil {
		return nil, v.err
	}
	return v.reply.Scope.leases(site, v.src.Observed)
}

// shorten keeps a foreign message readable on one line.
func shorten(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}

// windowsWait leaves time to use the answer. What was read expires 30 seconds
// after the start.
var windowsWait = 20 * time.Second

var dialSSH = (&net.Dialer{Timeout: 5 * time.Second}).DialContext

// run starts one command and returns what it wrote. The server must own the
// configured host key, and the session gets no terminal, agent or forwarding.
func (w Windows) run(ctx context.Context, command string) (_ []byte, failed bool, _ error) {
	pem, err := secret.Read(w.KeyFile)
	if err != nil {
		return nil, false, secret.Reason(err, "missing SSH key")
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, false, errors.New("unsupported SSH key. Use a private key without a passphrase")
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey([]byte(w.HostKey))
	if err != nil {
		return nil, false, errors.New("unreadable host key")
	}
	ctx, cancel := context.WithTimeout(ctx, windowsWait)
	defer cancel()
	raw, err := dialSSH(ctx, "tcp", w.Server)
	if err != nil {
		return nil, false, errors.New("Windows server unavailable")
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	raw.SetDeadline(deadline)
	algorithms := []string{host.Type()}
	if host.Type() == ssh.KeyAlgoRSA {
		algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	wrong := false
	conn, channels, requests, err := ssh.NewClientConn(raw, w.Server, &ssh.ClientConfig{
		User: w.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), host.Marshal()) {
				wrong = true
				return errors.New("other host key")
			}
			return nil
		},
	})
	switch {
	case wrong:
		return nil, false, errors.New("the server has another host key than the one configured. Find out why before you change the profile")
	case err != nil && strings.Contains(err.Error(), "unable to authenticate"):
		return nil, false, errors.New("the Windows server refused this user and key")
	case err != nil:
		return nil, false, errors.New("no usable SSH connection to the Windows server")
	}
	client := ssh.NewClient(conn, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return nil, false, errors.New("the Windows server refused a session")
	}
	defer session.Close()
	reply := &limited{left: maxServerReply, full: func() { raw.Close() }}
	session.Stdout = reply
	err = session.Run(command)
	if reply.left < 0 {
		return nil, false, errors.New("the Windows reply is larger than zonectl accepts")
	}
	if err != nil && !time.Now().Before(deadline) {
		return nil, false, fmt.Errorf("the Windows script needed more than %.0f seconds. The server is busy or a zone is too large for this reader", windowsWait.Seconds())
	}
	var exit *ssh.ExitError
	if err != nil && (!errors.As(err, &exit) || reply.buf.Len() == 0) {
		return nil, false, errors.New("the Windows script did not finish. Check that it is installed and that this user may run it")
	}
	return reply.buf.Bytes(), err != nil, nil
}

// limited collects a reply up to a size, and then ends the connection. The
// buffer is not embedded, because io.Copy would fill it past Write.
type limited struct {
	buf  bytes.Buffer
	left int
	full func()
}

func (l *limited) Write(p []byte) (int, error) {
	if l.left -= len(p); l.left < 0 {
		l.full()
		return 0, errors.New("too large")
	}
	return l.buf.Write(p)
}

// records turns one zone into the form that every DNS adapter uses.
func (z windowsZone) records(zone string) ([]ddi.Record, error) {
	if dns.Fqdn(strings.ToLower(z.Name)) != zone {
		return nil, errors.New("the Windows script answered for another zone")
	}
	if z.Type != "Primary" && z.Type != "Secondary" || z.Paused || z.Shutdown {
		return nil, errors.New("Windows DNS does not serve this zone. It is of type " + shorten(z.Type) + ", paused or shut down")
	}
	sets := map[[2]string]*ddi.Record{}
	var order [][2]string
	soa := 0
	for _, r := range z.Records {
		name := zone
		if r.Name != "@" && r.Name != "" {
			if name = strings.ToLower(r.Name); !strings.HasSuffix(name, ".") {
				name += "." + zone
			}
		}
		if _, ok := dns.IsDomainName(name); !ok || !dns.IsSubDomain(zone, name) || r.Type == "" || len(r.Type) > 20 {
			return nil, errors.New("out-of-zone record")
		}
		if r.Type == "SOA" {
			soa++
		}
		key := [2]string{name, r.Type}
		set := sets[key]
		if set == nil {
			set = &ddi.Record{Zone: zone, Name: name, Type: r.Type, TTL: r.TTL, ManagedType: managedType(r.Type)}
			sets[key] = set
			order = append(order, key)
		}
		set.TTL = min(set.TTL, r.TTL)
		value, ok := r.value()
		if !ok {
			// The type is there, but the script has no standard text for it.
			set.Policy = "zonectl cannot read the values of this type from Windows DNS"
			set.Values = nil
			continue
		}
		if set.Policy == "" && !slices.Contains(set.Values, value) {
			set.Values = append(set.Values, value)
		}
	}
	if soa != 1 || sets[[2]string{zone, "SOA"}] == nil {
		return nil, errors.New("incomplete zone, no single SOA")
	}
	out := []ddi.Record{}
	for _, k := range order {
		slices.Sort(sets[k].Values)
		out = append(out, *sets[k])
	}
	// These decide answers without being records.
	feature := func(kind, text string) {
		out = append(out, ddi.Record{Zone: zone, Name: zone, Type: kind, Policy: text})
	}
	if len(z.Policies) > 0 {
		feature("QUERY POLICY", "Windows query policies can answer some clients differently: "+shorten(strings.Join(z.Policies, ", ")))
	}
	if len(z.Scopes) > 1 {
		feature("ZONE SCOPE", "only the default zone scope was read. There are also: "+shorten(strings.Join(slices.DeleteFunc(slices.Clone(z.Scopes), func(s string) bool { return strings.EqualFold(s, z.Name) }), ", ")))
	}
	if z.Wins {
		feature("WINS", "Windows DNS asks WINS for names that this zone does not have")
	}
	return out, nil
}

// value writes the documented properties of a record as standard text.
func (r windowsRecord) value() (string, bool) {
	want := map[string]int{"A": 1, "AAAA": 1, "PTR": 1, "CNAME": 1, "NS": 1, "MX": 2, "SRV": 4, "TXT": 1, "SOA": 7}[r.Type]
	if want == 0 || len(r.Data) != want {
		return "", false
	}
	d := slices.Clone(r.Data)
	switch r.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(d[0])
		return ip.String(), err == nil && ip.Is4() == (r.Type == "A")
	case "TXT":
		// Several strings of one record may arrive as lines. They cannot be told
		// from line breaks inside a string, so such a value is not readable.
		if strings.ContainsAny(d[0], "\r\n") || len(d[0]) > 255 {
			return "", false
		}
		t := &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT}, Txt: []string{escapeTXT(d[0])}}
		return strings.TrimPrefix(t.String(), t.Hdr.String()), true
	}
	for i, v := range d {
		text := i == want-1
		if r.Type == "SOA" {
			text = i < 2
		}
		if !text {
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return "", false
			}
			continue
		}
		v = dns.Fqdn(strings.ToLower(v))
		if _, ok := dns.IsDomainName(v); !ok || strings.ContainsAny(v, " \t\r\n;\"") {
			return "", false
		}
		d[i] = v
	}
	return strings.Join(d, " "), true
}

// escapeTXT writes text the way the DNS library keeps it.
func escapeTXT(s string) string {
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

// clientMAC accepts the client identifier of an ordinary Ethernet client.
func clientMAC(id string) string {
	if mac, err := ddi.MAC(strings.ReplaceAll(strings.ToLower(id), "-", ":")); err == nil {
		return mac
	}
	return ""
}

var windowsOptions = map[int]string{3: "routers", 6: "domain-name-servers", 15: "domain-name", 42: "ntp-servers"}

// network describes the scope as every DHCP adapter does.
func (s *windowsScope) network(site ddi.Scope) (ddi.DHCP, error) {
	var d ddi.DHCP
	prefix := netip.MustParsePrefix(site.Prefix)
	mask, err := netip.ParseAddr(s.Mask)
	if err != nil || !mask.Is4() || s.ID != prefix.Addr().String() || binary.BigEndian.Uint32(mask.AsSlice()) != ^uint32(0)<<(32-prefix.Bits()) {
		return d, errors.New("the DHCP scope at the Windows server differs from this site's prefix")
	}
	bad := errors.New("the Windows script returned an unreadable DHCP scope")
	d.Prefix, d.Lifetime, d.Shared = site.Prefix, s.Lease, s.Superscope
	d.ConfigDigest = ddi.Fingerprint(s)
	rest := *s
	rest.Leases, rest.Reservations = nil, nil
	d.SettingsDigest = ddi.Fingerprint(rest)
	switch s.Updates {
	case "Never":
	case "Always", "OnClientRequest":
		d.DDNS = true
	default:
		return ddi.DHCP{}, errors.New("the Windows server did not report its dynamic DNS setting")
	}
	d.Options = map[string]string{}
	for _, list := range [][]windowsOption{s.ServerOptions, s.ScopeOptions} {
		for _, o := range list {
			name := windowsOptions[o.ID]
			if o.Policy != "" || o.Class != "" {
				continue // Only some clients get it. The policies are listed below.
			}
			if name != "" {
				d.Options[name] = strings.Join(o.Value, ", ")
			}
			if n, err := strconv.ParseInt(first(o.Value), 10, 64); err == nil && n > 0 && n < math.MaxInt32 {
				switch o.ID {
				case 58:
					d.Renew = int(n)
				case 59:
					d.Rebind = int(n)
				}
			}
		}
	}
	pools, err := s.pools(prefix)
	if err != nil {
		return ddi.DHCP{}, err
	}
	d.Pools = pools
	for _, r := range s.Reservations {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil || !prefix.Contains(ip) {
			return ddi.DHCP{}, bad
		}
		a := ddi.Assignment{Address: ip.String(), Device: cmp.Or(clientMAC(r.Client), ddi.OtherIdentifier), Name: strings.ToLower(r.Name)}
		d.Reservations = append(d.Reservations, a)
		d.ReservationDigests = append(d.ReservationDigests, ddi.Fingerprint(r))
	}
	limit := func(on bool, text string) {
		if on {
			d.Restricts = append(d.Restricts, text)
		}
	}
	limit(s.State != "Active", "The scope is not active")
	limit(s.AllowList, "The server serves only the devices on its allow list")
	limit(s.DenyList, "The server ignores the devices on its deny list")
	if s.UsesPolicies {
		for _, p := range s.Policies {
			d.Classes = append(d.Classes, ddi.ClientClass{Name: "Windows policy " + shorten(p), Options: map[string]string{}})
		}
	}
	if f := s.Failover; f != nil {
		limit(true, fmt.Sprintf("The scope is shared with %s in the failover relationship %s (%s, state %s). Only this server was read", shorten(f.Partner), shorten(f.Name), shorten(f.Mode), shorten(f.State)))
	}
	return d, nil
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// pools returns the address range of the scope without its exclusions.
func (s *windowsScope) pools(prefix netip.Prefix) ([]string, error) {
	number := func(text string) (uint32, bool) {
		ip, err := netip.ParseAddr(text)
		if err != nil || !ip.Is4() || !prefix.Contains(ip) {
			return 0, false
		}
		return binary.BigEndian.Uint32(ip.AsSlice()), true
	}
	bad := errors.New("the Windows script returned an unreadable address range")
	lo, ok1 := number(s.First)
	hi, ok2 := number(s.Last)
	if !ok1 || !ok2 || hi < lo {
		return nil, bad
	}
	type span struct{ lo, hi uint32 }
	var out []span
	var holes []span
	for _, x := range s.Exclusions {
		a, ok1 := number(x[0])
		b, ok2 := number(x[1])
		if !ok1 || !ok2 || b < a {
			return nil, bad
		}
		holes = append(holes, span{a, b})
	}
	slices.SortFunc(holes, func(a, b span) int { return cmp.Compare(a.lo, b.lo) })
	next := uint64(lo)
	for _, h := range holes {
		if h.lo > hi {
			break
		}
		if uint64(h.lo) > next {
			out = append(out, span{uint32(next), h.lo - 1})
		}
		next = max(next, uint64(h.hi)+1)
	}
	if next <= uint64(hi) {
		out = append(out, span{uint32(next), hi})
	}
	text := func(n uint32) string {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		return netip.AddrFrom4(b).String()
	}
	pools := []string{}
	for _, p := range out {
		pools = append(pools, text(p.lo)+"-"+text(p.hi))
	}
	return pools, nil
}

// leases lists what the server granted. The server names the end of a lease
// only, and none for a reservation in use.
func (s *windowsScope) leases(site ddi.Scope, now time.Time) ([]ddi.Lease, error) {
	prefix := netip.MustParsePrefix(site.Prefix)
	out := []ddi.Lease{}
	for _, l := range s.Leases {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil || !prefix.Contains(ip) {
			return nil, errors.New("unexpected lease")
		}
		x := ddi.Lease{Address: ip.String(), Device: cmp.Or(clientMAC(l.Client), ddi.OtherIdentifier), End: l.Ends}
		switch l.State {
		case "InactiveReservation":
			continue // The device has no lease now.
		case "Active", "ActiveReservation", "Offered":
			if x.End == 0 {
				x.Start, x.End = now.Unix(), noEnd
			}
		case "Declined":
			x.State = 1
			if x.End == 0 {
				x.End = noEnd
			}
		case "Expired":
			x.State = 2
			if x.End == 0 {
				x.End = now.Unix() // at the latest
			}
		default:
			return nil, errors.New("the Windows server reports a lease in an unknown state: " + shorten(l.State))
		}
		if x.Start == 0 {
			x.Start = min(now.Unix(), x.End-int64(s.Lease))
		}
		out = append(out, x)
	}
	return out, nil
}
