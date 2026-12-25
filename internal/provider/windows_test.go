// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"zonectl/internal/ddi"
	"zonectl/internal/standin"
)

func sshKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer, path
}

func sampleWindows() windowsReply {
	rec := func(name, typ string, data ...string) windowsRecord {
		return windowsRecord{Name: name, Type: typ, TTL: 1200, Data: data}
	}
	zone := func(name string, more ...windowsRecord) windowsZone {
		soa := rec("@", "SOA", "dc1.lab.test.", "hostmaster.lab.test.", "42", "900", "600", "86400", "3600")
		return windowsZone{Name: name, Type: "Primary", Integrated: true, Updates: "Secure", Scopes: []string{name}, Records: append([]windowsRecord{soa, rec("@", "NS", "dc1.lab.test.")}, more...)}
	}
	s := &windowsScope{ID: "192.0.2.0", Mask: "255.255.255.0", First: "192.0.2.20", Last: "192.0.2.200", State: "Active", Updates: "Never", Lease: 691200,
		Exclusions:    [][2]string{{"192.0.2.40", "192.0.2.99"}, {"192.0.2.20", "192.0.2.29"}, {"192.0.2.90", "192.0.2.110"}, {"192.0.2.200", "192.0.2.200"}},
		ServerOptions: []windowsOption{{ID: 6, Value: []string{"192.0.2.9"}}, {ID: 42, Value: []string{"192.0.2.8"}}},
		ScopeOptions:  []windowsOption{{ID: 3, Value: []string{"192.0.2.1"}}, {ID: 6, Value: []string{"192.0.2.10", "192.0.2.11"}}, {ID: 15, Value: []string{"lab.test"}}, {ID: 15, Policy: "phones", Value: []string{"other.test"}}}}
	s.Reservations = append(s.Reservations, struct{ IP, Client, Name, Type string }{"192.0.2.45", "02-00-00-00-00-45", "Plotter.lab.test", "Both"}, struct{ IP, Client, Name, Type string }{"192.0.2.46", "01-02-03", "odd", "Dhcp"})
	lease := func(ip, client, state string, ends int64) {
		s.Leases = append(s.Leases, struct {
			IP, Client, Name, State string
			Ends                    int64
		}{ip, client, "", state, ends})
	}
	soon := time.Now().Add(time.Hour).Unix()
	lease("192.0.2.45", "02-00-00-00-00-45", "ActiveReservation", 0)
	lease("192.0.2.46", "01-02-03", "InactiveReservation", 0)
	lease("192.0.2.30", "02-00-00-00-00-30", "Active", soon)
	lease("192.0.2.31", "2e-02-00-c0", "Declined", soon)
	lease("192.0.2.32", "02-00-00-00-00-32", "Expired", soon-7200)
	return windowsReply{Format: "zonectl.windows/1", Scope: s, Zones: []windowsZone{
		zone("lab.test", rec("plotter", "A", "192.0.2.45"), rec("shared", "A", "192.0.2.61"), rec("shared", "A", "192.0.2.60"), rec("mail", "MX", "10", "Mail.lab.test."),
			rec("_sip._tcp", "SRV", "1", "2", "5060", "sip.lab.test."), rec("note", "TXT", `say "hi"; \ ok`), rec("lines", "TXT", "one\r\ntwo"), rec("odd", "TYPE257"), rec("dc1", "A", "192.0.2.10")),
		zone("2.0.192.in-addr.arpa", rec("45", "PTR", "Plotter.lab.test.")),
	}}
}

type windowsLab struct {
	config   Config
	reply    windowsReply
	raw      []byte // sent instead of reply if set
	code     uint32
	wait     time.Duration // before every answer
	commands []string
}

func newWindows(t *testing.T) *windowsLab {
	t.Helper()
	key, path := sshKey(t)
	host, _ := sshKey(t)
	l := &windowsLab{reply: sampleWindows()}
	server := standin.Windows{User: `EXAMPLE\zonectl`, Key: key.PublicKey(), Host: host, Answer: func(cmd string) ([]byte, uint32) {
		l.commands = append(l.commands, cmd)
		time.Sleep(l.wait)
		if l.raw != nil {
			return l.raw, l.code
		}
		out := l.reply
		if !strings.Contains(cmd, " -Scope ") {
			out.Scope = nil
		}
		_, list, _ := strings.Cut(cmd, " -Zones ")
		list, _, _ = strings.Cut(list, " ")
		out.Zones = nil
		for _, z := range l.reply.Zones {
			if slices.Contains(strings.Split(list, ","), z.Name) {
				out.Zones = append(out.Zones, z)
			}
		}
		raw, _ := json.Marshal(out)
		return raw, l.code
	}}
	// Both sides of SSH write first, so a pipe in memory would block. A socket
	// in a private folder opens nothing on the network.
	dir, err := os.MkdirTemp("", "ssh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go server.Serve(conn)
		}
	}()
	before := dialSSH
	dialSSH = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", ln.Addr().String())
	}
	t.Cleanup(func() { dialSSH = before; ln.Close() })
	l.config = Config{Authority: "192.0.2.10:53", Resolver: "192.0.2.11:53",
		Scope:   ddi.Scope{Tenant: "t", Site: "s", Domain: "d", View: "v", Prefix: "192.0.2.0/24", Zone: "lab.test.", Reverse: "2.0.192.in-addr.arpa.", SubnetID: 7},
		Windows: &Windows{Server: "192.0.2.10:22", User: `EXAMPLE\zonectl`, KeyFile: path, HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), DNS: true, DHCP: true}}
	return l
}

func TestWindowsSite(t *testing.T) {
	l := newWindows(t)
	c := l.config
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s := c.collect(context.Background(), []ddi.Assignment{{Address: "192.0.2.45", Name: "plotter.lab.test.", Device: "02:00:00:00:00:45", Owner: "x"}}, nil)
	for _, src := range s.Sources {
		if src.Problem != "" {
			t.Fatal(src)
		}
	}
	if !s.Complete(time.Now()) || s.Managed() || s.DNS != ddi.WindowsDNS || s.DHCPServer != ddi.WindowsDHCP {
		t.Fatal("complete", s.Sources, s.DNS, s.DHCPServer)
	}
	if len(l.commands) != 1 || l.commands[0] != windowsCommand+" -Zones lab.test,2.0.192.in-addr.arpa -Scope 192.0.2.0" {
		t.Fatal(l.commands)
	}
	got := map[string]string{}
	for _, r := range s.Records {
		got[r.Name+" "+r.Type] = strings.Join(r.Values, "|") + r.Policy
	}
	for k, want := range map[string]string{
		"lab.test. SOA": "dc1.lab.test. hostmaster.lab.test. 42 900 600 86400 3600", "shared.lab.test. A": "192.0.2.60|192.0.2.61",
		"mail.lab.test. MX": "10 mail.lab.test.", "_sip._tcp.lab.test. SRV": "1 2 5060 sip.lab.test.", "note.lab.test. TXT": `"say \"hi\"; \\ ok"`,
		"45.2.0.192.in-addr.arpa. PTR": "plotter.lab.test.",
	} {
		if got[k] != want {
			t.Errorf("%s is %q, want %q", k, got[k], want)
		}
	}
	for _, k := range []string{"lines.lab.test. TXT", "odd.lab.test. TYPE257"} {
		if !strings.Contains(got[k], "cannot read") {
			t.Error(k, "was guessed", got[k])
		}
	}
	n := s.Network
	if !slices.Equal(n.Pools, []string{"192.0.2.30-192.0.2.39", "192.0.2.111-192.0.2.199"}) {
		t.Error("pools", n.Pools)
	}
	if n.Options["domain-name-servers"] != "192.0.2.10, 192.0.2.11" || n.Options["domain-name"] != "lab.test" || n.Options["routers"] != "192.0.2.1" || n.Options["ntp-servers"] != "192.0.2.8" || n.Lifetime != 691200 || n.DDNS || len(n.Restricts) != 0 {
		t.Error("options", n.Options, n.Restricts)
	}
	if len(n.Reservations) != 2 || n.Reservations[0].Device != "02:00:00:00:00:45" || n.Reservations[1].Device != ddi.OtherIdentifier {
		t.Error("reservations", n.Reservations)
	}
	states := map[string]int{}
	for _, x := range n.Leases {
		states[x.Address] = x.State
	}
	if len(states) != 4 || states["192.0.2.31"] != 1 || states["192.0.2.32"] != 2 || states["192.0.2.45"] != 0 {
		t.Error("leases", n.Leases)
	}
	for _, f := range s.Findings(now.Add(time.Second)) {
		if strings.Contains(f.Source+f.Problem, "Kea") || f.Name == "plotter.lab.test." {
			t.Error("finding", f)
		}
	}
	_, err := ddi.Propose(s, ddi.Range{First: "192.0.2.50", Last: "192.0.2.59"}, nil, ddi.Request{Name: "new.lab.test", Device: "02:00:00:00:00:99", Owner: "x", Reason: "y", RetireOn: "2099-01-01"}, "dev", "id-1", time.Now())
	if err == nil || !strings.Contains(err.Error(), "only reads Windows DHCP") {
		t.Error("request on a site that is only read:", err)
	}
	if _, err := c.Writer(Grant{Scope: c.Scope, Lock: "/l", Socket: "/s", API: "127.0.0.1:1", Exclusive: true}); err == nil {
		t.Error("accepted a write grant")
	}
}

func TestWindowsSettings(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*windowsReply)
		want string
	}{
		"dynamic DNS": {func(r *windowsReply) { r.Scope.Updates = "OnClientRequest" }, "has dynamic DNS enabled"},
		"inactive":    {func(r *windowsReply) { r.Scope.State = "Inactive" }, "The scope is not active"},
		"allow list":  {func(r *windowsReply) { r.Scope.AllowList = true }, "allow list"},
		"failover": {func(r *windowsReply) {
			r.Scope.Failover = &struct{ Name, Partner, Mode, State string }{"pair", "dc2.lab.test", "LoadBalance", "Normal"}
		}, "failover relationship pair"},
		"policy":     {func(r *windowsReply) { r.Zones[0].Policies = []string{"guests"} }, "query policies"},
		"zone scope": {func(r *windowsReply) { r.Zones[0].Scopes = []string{"lab.test", "branch"} }, "There are also: branch"},
	} {
		l := newWindows(t)
		tc.edit(&l.reply)
		s := l.config.collect(context.Background(), nil, nil)
		if !s.Complete(time.Now()) || !slices.ContainsFunc(s.Findings(time.Now()), func(f ddi.Finding) bool { return strings.Contains(f.Problem, tc.want) }) {
			t.Error(name, s.Sources, s.Findings(time.Now()))
		}
	}
}

func TestWindowsFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*windowsLab)
		want string
	}{
		"other scope":   {func(l *windowsLab) { l.reply.Scope.Mask = "255.255.255.128" }, "differs from this site's prefix"},
		"paused zone":   {func(l *windowsLab) { l.reply.Zones[0].Paused = true }, "does not serve this zone"},
		"stub zone":     {func(l *windowsLab) { l.reply.Zones[0].Type = "Stub" }, "does not serve this zone"},
		"no SOA":        {func(l *windowsLab) { l.reply.Zones[0].Records = l.reply.Zones[0].Records[1:] }, "no single SOA"},
		"foreign lease": {func(l *windowsLab) { l.reply.Scope.Leases[0].IP = "198.51.100.1" }, "unexpected lease"},
		"new state":     {func(l *windowsLab) { l.reply.Scope.Leases[0].State = "Quarantined" }, "unknown state: Quarantined"},
		"no DNS policy": {func(l *windowsLab) { l.reply.Scope.Updates = "" }, "did not report its dynamic DNS"},
		"range":         {func(l *windowsLab) { l.reply.Scope.Last = "192.0.2.3" }, "unreadable address range"},
		"missing zone":  {func(l *windowsLab) { l.reply.Zones = l.reply.Zones[:1] }, "incomplete answer"},
		"cut off":       {func(l *windowsLab) { l.raw = []byte(`{"Format":"zonectl.windows/1","Zon`) }, "did not answer as expected"},
		"not installed": {func(l *windowsLab) { l.raw, l.code = []byte{}, 1 }, "Check that it is installed"},
		"failed":        {func(l *windowsLab) { l.code = 1 }, "incomplete answer"},
		"no leases":     {func(l *windowsLab) { l.reply.Scope.Leases = nil }, "incomplete answer"},
		"no fixed":      {func(l *windowsLab) { l.reply.Scope.Reservations = nil }, "incomplete answer"},
		"no exclusions": {func(l *windowsLab) { l.reply.Scope.Exclusions = nil }, "incomplete answer"},
		"no records":    {func(l *windowsLab) { l.reply.Zones[1].Records = nil }, "incomplete answer"},
		"too large":     {func(l *windowsLab) { l.raw = bytes.Repeat([]byte(" "), maxServerReply+1) }, "larger than zonectl accepts"},
		"script error": {func(l *windowsLab) {
			l.raw, l.code = []byte(`{"Format":"zonectl.windows/1","Problem":"Access denied\r\nto DC1"}`), 1
		}, "Access denied to DC1"},
		"host key": {func(l *windowsLab) {
			other, _ := sshKey(t)
			l.config.Windows.HostKey = string(ssh.MarshalAuthorizedKey(other.PublicKey()))
		}, "another host key"},
		"user key": {func(l *windowsLab) { _, l.config.Windows.KeyFile = sshKey(t) }, "refused this user and key"},
		"open key": {func(l *windowsLab) { os.Chmod(l.config.Windows.KeyFile, 0644) }, "open to other users"},
	} {
		l := newWindows(t)
		tc.edit(l)
		s := l.config.collect(context.Background(), nil, nil)
		found := slices.ContainsFunc(s.Sources, func(x ddi.Source) bool { return strings.Contains(x.Problem, tc.want) })
		if s.Complete(time.Now()) || !found || len(s.Sources) != 4 {
			t.Error(name, s.Sources)
		}
	}
	for name, edit := range map[string]func(*Config){
		"option in user": func(c *Config) { c.Windows.User = "-oProxyCommand=x" },
		"no role":        func(c *Config) { c.Windows.DNS, c.Windows.DHCP = false, false },
		"no host key":    func(c *Config) { c.Windows.HostKey = "" },
		"two keys":       func(c *Config) { c.Windows.HostKey += c.Windows.HostKey },
		"host name":      func(c *Config) { c.Windows.Server = "dc1.lab.test:22" },
		"second zones":   func(c *Config) { c.API, c.KeyFile = "127.0.0.1:8081", "/k" },
		"second DHCP":    func(c *Config) { c.Socket = "/run/kea" },
		"no DHCP":        func(c *Config) { c.Windows.DHCP = false },
	} {
		l := newWindows(t)
		edit(&l.config)
		if l.config.Validate() == nil {
			t.Error("accepted", name)
		}
	}
	// One role each. The other one keeps its own source.
	l := newWindows(t)
	l.config.Windows.DNS, l.config.API, l.config.KeyFile = false, "127.0.0.1:8081", "/k"
	if err := l.config.Validate(); err != nil {
		t.Error(err)
	}
	l = newWindows(t)
	l.config.Windows.DHCP, l.config.Socket = false, "/run/kea"
	if err := l.config.Validate(); err != nil {
		t.Error(err)
	}
}

func TestWindowsOddValues(t *testing.T) {
	s := sampleWindows().Scope
	s.Exclusions = append(s.Exclusions, [2]string{"192.0.2.210", "192.0.2.220"})
	pools, err := s.pools(netip.MustParsePrefix("192.0.2.0/24"))
	if err != nil || !slices.Equal(pools, []string{"192.0.2.30-192.0.2.39", "192.0.2.111-192.0.2.199"}) {
		t.Error("an exclusion after the range changed the pools", pools, err)
	}
	now := time.Now()
	for i := range s.Leases {
		s.Leases[i].Ends = 0
	}
	leases, err := s.leases(ddi.Scope{Prefix: "192.0.2.0/24"}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range leases {
		if l.Start <= 0 || l.State == 1 && l.End != noEnd || l.State == 2 && l.End != now.Unix() {
			t.Error("a lease without an end", l)
		}
	}
}

// The zones can move to another provider while Windows keeps the DHCP scope.
func TestWindowsZonesMoveAway(t *testing.T) {
	l := newWindows(t)
	m := Move{API: "127.0.0.1:8081", KeyFile: "/k", Authority: "192.0.2.30:53", Update: "127.0.0.1:8081", Lock: "/l"}
	for _, dhcp := range []bool{true, false} {
		c := l.config
		w := *c.Windows
		w.DHCP = dhcp
		c.Windows = &w
		if !dhcp {
			c.Socket = "/run/kea"
		}
		to, err := m.Writer(c)
		if err != nil || to.DNSSystem() != ddi.PowerDNS || (to.Windows != nil) != dhcp || !c.Windows.DNS {
			t.Error(dhcp, err, to.Windows)
		}
		records, err := c.ReadZone(context.Background(), "lab.test.")
		if err != nil || len(records) != 10 {
			t.Error(err, len(records))
		}
	}
	if cmd := l.commands[len(l.commands)-1]; cmd != windowsCommand+" -Zones lab.test" {
		t.Error(cmd)
	}
}

// A server that takes too long is named as such, not as a missing script.
func TestWindowsSlow(t *testing.T) {
	before := windowsWait
	windowsWait = 3 * time.Second // the connection itself takes a while on a busy computer
	t.Cleanup(func() { windowsWait = before })
	l := newWindows(t)
	l.wait = 10 * time.Second
	s := l.config.collect(context.Background(), nil, nil)
	if s.Complete(time.Now()) || len(s.Sources) != 4 || !strings.Contains(s.Sources[0].Problem, "needed more than") {
		t.Error(s.Sources)
	}
}

// What the script printed in real PowerShell, with imitated server commands.
// lab/windows-script records it again after a change to the script.
func TestWindowsRealPowerShell(t *testing.T) {
	raw, err := os.ReadFile("testdata/windows-answer.json")
	if err != nil {
		t.Fatal(err)
	}
	var kept struct {
		Script string
		Answer json.RawMessage
	}
	if err := json.Unmarshal(raw, &kept); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(WindowsScript))) != kept.Script {
		t.Fatal("the script changed. Run lab/windows-script record")
	}
	l := newWindows(t)
	l.raw = kept.Answer
	s := l.config.collect(context.Background(), nil, nil)
	for _, x := range s.Sources {
		if x.Problem != "" {
			t.Error(x.System, x.Problem)
		}
	}
	got := map[string]string{}
	for _, r := range s.Records {
		got[r.Name+" "+r.Type] = strings.Join(r.Values, "|") + r.Policy
	}
	for name, want := range map[string]string{
		"lab.test. SOA":                "ns.lab.test. admin.lab.test. 4000000000 900 600 86400 3600",
		"lab.test. NS":                 "ns.lab.test.",
		"lab.test. MX":                 "10 mail.lab.test.",
		"plotter.lab.test. A":          "192.0.2.46",
		"plotter.lab.test. AAAA":       "2001:db8::46",
		"print.lab.test. CNAME":        "plotter.lab.test.",
		"_ldap._tcp.lab.test. SRV":     "0 100 389 dc.lab.test.",
		"note.lab.test. TXT":           `"say \"hi\" \\ B\195\188ro"`,
		"46.2.0.192.in-addr.arpa. PTR": "plotter.lab.test.",
		"odd.lab.test. TYPE65280":      "zonectl cannot read the values of this type from Windows DNS",
	} {
		if got[name] != want {
			t.Errorf("%s: got %q, want %q", name, got[name], want)
		}
	}
	d := s.Network
	if !slices.Equal(d.Pools, []string{"192.0.2.50-192.0.2.59", "192.0.2.70-192.0.2.99"}) || d.Lifetime != 28800 || !d.DDNS ||
		d.Options["routers"] != "192.0.2.1" || d.Options["domain-name-servers"] != "192.0.2.10, 192.0.2.11" ||
		len(d.Reservations) != 1 || d.Reservations[0].Device != "02:00:00:00:00:46" || len(d.Classes) != 1 || len(d.Restricts) != 2 {
		t.Errorf("%+v", d)
	}
	if len(d.Leases) != 3 || d.Leases[0].End != noEnd || d.Leases[1].End != 1798207200 || d.Leases[2].State != 1 || d.Leases[2].End != noEnd {
		t.Errorf("%+v", d.Leases)
	}
}

// The script is plain ASCII and only reads.
func TestWindowsScript(t *testing.T) {
	for i, c := range WindowsScript {
		if c > '~' || c < ' ' && c != '\n' {
			t.Fatal("unusual character at", i)
		}
	}
	for _, line := range strings.Split(WindowsScript, "\n") {
		for _, word := range []string{"Set-Dns", "Set-Dhcp", "Add-Dns", "Add-Dhcp", "Remove-", "Invoke-", "Start-", "Stop-", "Import-", "Out-File", "Set-Content"} {
			if strings.Contains(line, word) {
				t.Error("the script must not change anything:", line)
			}
		}
	}
}
