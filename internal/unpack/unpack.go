// SPDX-License-Identifier: BUSL-1.1

// Package unpack turns a configuration export into files that other software
// reads: standard zone files, a Kea subnet, the plan as CSV and NetBox imports.
// It needs no server, no token and no network.
package unpack

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Bundle holds the parts of an export that can become files. Approvals and
// history stay in the export.
type Bundle struct {
	Format     string
	Created    time.Time
	Inventory  ddi.Snapshot
	Ownership  []Change
	Exceptions []string
	Zones      []ddi.Record // of further zones
	Policy     string       // the one among them with rules about names of others
	Settings   []ddi.Record // of the resolver and the subnet
	Domains    []ddi.Registration
	// NetworkPlan is there if this site looked after it.
	NetworkPlan *struct{ Entries []ddi.Block }
}

// Change is a device that zonectl added or removed itself.
type Change struct {
	Plan  ddi.Plan
	State string
}

// added returns the devices in service that the saved address plan lacks. The
// files would otherwise forget everything that zonectl published.
func added(b Bundle, note func(string, ...any)) (out []ddi.Assignment) {
	for _, c := range b.Ownership {
		a := c.Plan.Claim
		if c.Plan.Scope != b.Inventory.Scope || !slices.Contains(ddi.InService, c.State) {
			continue
		}
		if !slices.ContainsFunc(b.Inventory.Plan, func(x ddi.Assignment) bool { return x.Address == a.Address && x.Device == a.Device }) {
			note("%s at %s was added by change %s and is not in the saved plan. The files include it. Its retirement date is %s.", a.Name, a.Address, c.Plan.ID, c.Plan.RetireOn)
			out = append(out, a)
		}
	}
	return
}

// Files returns the content of each file by its relative path. Everything that
// could not be written is named in REVIEW.txt.
func Files(b Bundle) (map[string][]byte, error) {
	s := b.Inventory
	if b.Format != "zonectl.local/v1" {
		return nil, errors.New("this is not a configuration export from zonectl")
	}
	if err := s.Scope.Validate(); err != nil {
		return nil, errors.New("the export has no usable site: " + err.Error())
	}
	out := map[string][]byte{}
	var notes []string
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }
	extra := added(b, note)
	plan, err := planCSV(slices.Concat(s.Plan, extra))
	if err != nil {
		return nil, err
	}
	out["plan.csv"] = plan
	if b.NetworkPlan != nil {
		if out["networks.csv"], err = table(ddi.NetSheet(b.NetworkPlan.Entries)); err != nil {
			return nil, err
		}
	}
	if len(b.Domains) > 0 {
		if out["domains.csv"], err = table(ddi.DomainSheet(b.Domains)); err != nil {
			return nil, err
		}
	}
	if err := source(s, out, note); err != nil {
		return nil, err
	}
	copies := make(map[ddi.Finding]zoneCopy)
	if err := zones(s, b.Zones, out, copies, note); err != nil {
		return nil, err
	}
	resolver(b.Settings, out, note)
	if err := kea(s, b.Settings, out, note); err != nil {
		return nil, err
	}
	if err := netbox(s, extra, out, note); err != nil {
		return nil, err
	}
	list := s.Findings(s.Read())
	if len(list) > 0 {
		rows := [][]string{{"address", "name", "source", "problem", "action"}}
		for _, f := range list {
			if c, ok := copies[f]; ok {
				f.Action = "No values copied. See REVIEW.txt and the original export."
				if c.written > 0 {
					f.Action = fmt.Sprintf("Copied %d of %d values to %s. Review before loading.", c.written, c.total, c.path)
				}
			}
			rows = append(rows, []string{f.Address, f.Name, f.Source, oneLine(f.Problem), oneLine(f.Action)})
		}
		if out["findings.csv"], err = table(quoted(rows)); err != nil {
			return nil, err
		}
	}
	var text strings.Builder
	fmt.Fprintf(&text, "Site %s of %s, exported %s.\nCheck every point below before you serve anything from these files.\n", s.Scope.Site, s.Scope.Tenant, b.Created.UTC().Format(time.RFC3339))
	fmt.Fprintf(&text, "This version of unpack reports %d findings in the archived observations. Earlier versions may have reported a different count. No live systems were queried.\n", len(list))
	section := func(title string, lines []string) {
		fmt.Fprintf(&text, "\n%s\n", title)
		for _, l := range lines {
			fmt.Fprintf(&text, "- %s\n", oneLine(l))
		}
		if len(lines) == 0 {
			fmt.Fprintln(&text, "- Nothing.")
		}
	}
	apart := s.Disagreements(s.Read())
	if len(apart) > 0 {
		section("Decide first, because the plan and the services disagree", append([]string{"plan.csv and the files for NetBox follow the plan. The zone files and the file for Kea follow the services."}, apart...))
	}
	section("Archived observations", observationTimes(s))
	section("How to use the files", usage(b, out))
	section("Left out or changed in these files", notes)
	section("Exceptions recorded with the export", slices.DeleteFunc(slices.Clone(b.Exceptions), func(text string) bool {
		// Earlier exports ended the same disagreement before the PTR warning.
		return slices.ContainsFunc(apart, func(line string) bool {
			return line == text || strings.HasPrefix(text, "The plan and the services disagree about ") && strings.HasPrefix(line, text+" ")
		})
	}))
	out["REVIEW.txt"] = []byte(text.String())
	return out, nil
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// usage says what each file is for. Whoever reads it may have no zonectl any more.
func usage(b Bundle, out map[string][]byte) []string {
	lines := []string{"Never load them into a second server while the old one still answers for a zone or serves the subnet."}
	add := func(path, text string) {
		if out[path] != nil {
			lines = append(lines, path+" "+text)
		}
	}
	example := strings.TrimSuffix(b.Inventory.Scope.Zone, ".")
	lines = append(lines, "The files in zones are standard zone files. BIND 9, NSD and Knot name such a file in their configuration. PowerDNS reads one with a command such as: pdnsutil load-zone "+example+" zones/"+example+".zone")
	add("zones/"+strings.TrimSuffix(b.Policy, ".")+".zone", "holds rules about names of others, such as blocked ones. Load it as a response policy zone (RPZ), and not as an ordinary zone. BIND 9 has response-policy for that, and PowerDNS Recursor has rpzFile in its Lua configuration.")
	add("resolver/forward-zones.txt", "says which servers the resolver asked for a zone. PowerDNS Recursor reads it with the setting forward-zones-file.")
	add("resolver/allow-from.txt", "says who may ask the resolver. PowerDNS Recursor reads it with the setting allow-from-file.")
	add("kea-dhcp4.json", "holds the subnet. Copy it into the configuration of your Kea server, and test that before you use it: kea-dhcp4 -t FILE")
	add("kea-dhcp6.json", "holds the subnet. Copy it into the configuration of your Kea server, and test that before you use it: kea-dhcp6 -t FILE")
	add("plan.csv", "is the address plan with the devices that zonectl added. Every spreadsheet opens it, and zonectl reads it again.")
	add("networks.csv", "is the network plan. Every spreadsheet opens it, and zonectl reads it again.")
	add("domains.csv", "is the register of domains with their owners and dates. Every spreadsheet opens it, and zonectl reads it again.")
	add("source-records.csv", "names each record of the product that owned the plan.")
	add("findings.csv", "lists what did not fit together at the time of the export, and what to do about it.")
	if slices.ContainsFunc(slices.Collect(maps.Keys(out)), func(path string) bool { return strings.HasPrefix(path, "netbox/") }) {
		lines = append(lines, "The files in netbox are for the import pages of NetBox 4. Import them in the order of their numbers. If a number is missing, there was nothing of that kind.")
	}
	return lines
}

func planCSV(plan []ddi.Assignment) ([]byte, error) {
	rows := [][]string{{"address", "name", "device", "owner"}}
	tagged := slices.ContainsFunc(plan, func(a ddi.Assignment) bool { return a.Tags != "" })
	if tagged {
		rows[0] = append(rows[0], "tags")
	}
	for _, a := range plan {
		row := []string{a.Address, a.Name, a.Device, a.Owner}
		if tagged {
			row = append(row, a.Tags)
		}
		rows = append(rows, row)
	}
	return table(quoted(rows))
}

// quoted marks every text that a spreadsheet would run as a formula. People
// open these files in one, and others chose some of the texts.
func quoted(rows [][]string) [][]string {
	for _, row := range rows {
		for i, cell := range row {
			row[i] = ddi.Quoted(cell)
		}
	}
	return rows
}

// runs tells whether a spreadsheet would do more with a text than show it. A
// phone number is no formula.
func runs(cell string) bool {
	return cell != "" && (strings.ContainsRune("=@\t\r", rune(cell[0])) || strings.ContainsRune("+-", rune(cell[0])) && strings.ContainsFunc(cell, unicode.IsLetter))
}

// source writes one line for each record of the product that owned the plan,
// with its identifier. plan.csv has no place for addresses that are in use
// without being a device.
func source(s ddi.Snapshot, out map[string][]byte, note func(string, ...any)) error {
	if s.IPAM == nil {
		return nil
	}
	const name = "source-records.csv"
	rows := [][]string{{"record", "first", "last", "name", "device", "owner", "held_because", "fields_not_read"}}
	for _, r := range s.IPAM.Rows {
		rows = append(rows, []string{r.Record(), r.Address, r.Address, r.Name, r.Device, r.Owner, "", strings.Join(r.Unmapped, ", ")})
	}
	for _, o := range s.IPAM.Occupied {
		rows = append(rows, []string{o.Object, o.First, o.Last, o.Name, o.Device, "", oneLine(o.Reason), ""})
	}
	if held := len(s.IPAM.Occupied); held > 0 {
		note("%s held %d addresses or ranges that are not devices. plan.csv cannot hold them, so a site that starts from it can give them to a device. Keep them out of its reservation range. They are the lines with a reason in %s.", s.IPAM.Source.System, held, name)
	}
	raw, err := table(quoted(rows))
	out[name] = raw
	return err
}

func table(rows [][]string) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.WriteAll(rows); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Report the timestamps in the archive. Unpacking later cannot refresh them
// or establish which addresses are free now.
func observationTimes(s ddi.Snapshot) []string {
	lines := []string{"Check the live lease store before reuse. These times describe historical observations only."}
	source := func(src ddi.Source) {
		switch {
		case src.Problem != "":
			lines = append(lines, src.System+" unavailable. "+src.Problem)
		case src.Observed.IsZero() || !src.Expires.After(src.Observed):
			lines = append(lines, src.System+" has no reliable observation interval.")
		default:
			lines = append(lines, fmt.Sprintf("%s observed %s, expires %s.", src.System,
				src.Observed.UTC().Format(time.RFC3339Nano), src.Expires.UTC().Format(time.RFC3339Nano)))
		}
	}
	for _, src := range s.Sources {
		source(src)
	}
	if len(s.Sources) == 0 {
		lines = append(lines, "No provider observation times were recorded.")
	}
	if s.IPAM != nil {
		source(s.IPAM.Source)
	}
	if s.Replication != nil {
		source(s.Replication.Source)
	}
	leases := func(system string, entries []ddi.Lease) {
		// Keep the review small even for large subnets. Never interpret a
		// declined or an administratively held address as a current lease.
		for _, l := range entries[:min(10, len(entries))] {
			const lastRFC3339Second = 253402300799 // 9999-12-31T23:59:59Z
			if l.Start <= 0 || l.End <= l.Start || l.End > lastRFC3339Second {
				lines = append(lines, system+" "+l.Address+" has no reliable lease interval.")
				continue
			}
			lines = append(lines, fmt.Sprintf("%s %s from %s to %s (archived state %d).", system, l.Address,
				time.Unix(l.Start, 0).UTC().Format(time.RFC3339), time.Unix(l.End, 0).UTC().Format(time.RFC3339), l.State))
		}
		if len(entries) > 10 {
			lines = append(lines, fmt.Sprintf("Showing the first 10 of %d observations from %s. See the original export for all lease intervals.", len(entries), system))
		}
	}
	leases(s.DHCPSource(), s.Network.Leases)
	if s.Peer != nil {
		source(s.Peer.Source)
		leases("Kea peer", s.Peer.Network.Leases)
	}
	return lines
}

// signing lists records that a signer creates. Old signatures would make a
// rebuilt zone fail validation, so they are never carried over.
var signing = []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY}

type zoneCopy struct {
	path           string
	written, total int
}

func zonePath(zone string) string {
	// Some reverse zones have a slash in their name.
	return "zones/" + strings.ReplaceAll(strings.TrimSuffix(zone, "."), "/", "-") + ".zone"
}

func zones(s ddi.Snapshot, further []ddi.Record, out map[string][]byte, copies map[ddi.Finding]zoneCopy, note func(string, ...any)) error {
	type file struct {
		soa  dns.RR
		body []dns.RR
	}
	files := map[string]*file{}
	signed := map[string]bool{}
	for i, r := range slices.Concat(s.Records, further) {
		zone := r.Zone
		if _, ok := dns.IsDomainName(zone); !ok || zone == "." || zone != ddi.CanonicalName(zone) || strings.ContainsAny(zone, `\* `) || !dns.IsSubDomain(zone, r.Name) {
			return fmt.Errorf("the export has a record outside its zone: %q", r.Name)
		}
		f := files[zone]
		if f == nil {
			f = &file{}
			files[zone] = f
		}
		if r.Policy != "" {
			note("%s %s is decided by a provider feature (%s). It is not in the zone file.", r.Name, r.Type, r.Policy)
			continue
		}
		if r.HasComments {
			note("%s %s has comments at the provider. The export does not contain them.", r.Name, r.Type)
		}
		if len(r.Disabled) > 0 {
			note("%s %s has disabled values. They are not in the zone file: %s", r.Name, r.Type, strings.Join(r.Disabled, ", "))
		}
		written := 0
		for _, v := range r.Values {
			rr, err := parse(r, v)
			if err != nil {
				note("%s %s cannot be written as a standard record: %s", r.Name, r.Type, v)
				continue
			}
			switch {
			case slices.Contains(signing, rr.Header().Rrtype):
				signed[zone] = true
				continue
			case rr.Header().Rrtype == dns.TypeSOA:
				if f.soa != nil || r.Name != zone {
					return fmt.Errorf("the export has an unexpected SOA record at %q", r.Name)
				}
				f.soa = rr
			default:
				f.body = append(f.body, rr)
			}
			written++
		}
		if finding, excluded := s.DeviceExclusion(r); excluded && i < len(s.Records) {
			c := copies[finding]
			c.path = zonePath(zone)
			c.total += len(r.Values) + len(r.Disabled)
			c.written += written
			copies[finding] = c
		}
	}
	for _, zone := range []string{s.Scope.Zone, s.Scope.Reverse} {
		if files[zone] == nil {
			return errors.New("the export has no records for " + zone)
		}
	}
	for zone, f := range files {
		var b bytes.Buffer
		if f.soa == nil {
			note("%s has no SOA record in the export. Add one before you load its file.", zone)
		} else {
			fmt.Fprintln(&b, f.soa)
		}
		// A server needs the name servers before anything else can be judged.
		slices.SortStableFunc(f.body, func(a, b dns.RR) int {
			first := func(r dns.RR) int {
				if r.Header().Rrtype == dns.TypeNS && r.Header().Name == zone {
					return 0
				}
				return 1
			}
			return first(a) - first(b)
		})
		if !slices.ContainsFunc(f.body, func(r dns.RR) bool { return r.Header().Rrtype == dns.TypeNS && r.Header().Name == zone }) {
			note("%s has no NS record in the export. Add one before you load its file.", zone)
		}
		types := map[string][]string{}
		for _, rr := range f.body {
			fmt.Fprintln(&b, rr)
			h := rr.Header()
			if typ := dns.Type(h.Rrtype).String(); !slices.Contains(types[h.Name], typ) {
				types[h.Name] = append(types[h.Name], typ)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(types)) {
			if list := types[name]; len(list) > 1 && slices.Contains(list, "CNAME") {
				note("%s has a CNAME beside %s. Most servers refuse a zone with that. Keep one of them.", name, strings.Join(slices.DeleteFunc(list, func(t string) bool { return t == "CNAME" }), ", "))
			}
		}
		if soa, ok := f.soa.(*dns.SOA); ok && !slices.ContainsFunc(f.body, func(r dns.RR) bool {
			ns, ok := r.(*dns.NS)
			return ok && ns.Hdr.Name == zone && strings.EqualFold(ns.Ns, soa.Ns)
		}) {
			note("The SOA record of %s names %s as its primary, which is not one of its name servers. Correct it in the file if that is a placeholder.", zone, soa.Ns)
		}
		if signed[zone] {
			note("%s was signed. Its keys and signatures are left out. Sign the zone again and replace the DS record at the parent.", zone)
		}
		path := zonePath(zone)
		if out[path] != nil {
			return fmt.Errorf("two zones of the export would share the file %s", path)
		}
		out[path] = b.Bytes()
	}
	return nil
}

// resolver writes two files that a PowerDNS Recursor reads: which servers it asks
// for a zone, and which networks may ask it.
func resolver(settings []ddi.Record, out map[string][]byte, note func(string, ...any)) {
	const asks, answers = "resolver/forward-zones.txt", "resolver/allow-from.txt"
	var zones, clients strings.Builder
	for _, r := range settings {
		switch r.Type {
		case ddi.ForwardType:
			var servers []string
			further, bad := "", !plainName(r.Name)
			for _, v := range r.Values {
				kind, to, _ := strings.Cut(v, " ")
				at, err := netip.ParseAddrPort(to)
				if bad = bad || err != nil || kind != "authority" && kind != "resolver"; kind == "resolver" {
					further = "+"
				}
				servers = append(servers, at.String())
			}
			if bad || len(servers) == 0 {
				note("The servers for %q cannot be written to %s: %s", r.Name, asks, strings.Join(r.Values, ", "))
				continue
			}
			fmt.Fprintf(&zones, "%s%s=%s\n", further, r.Name, strings.Join(servers, ", "))
		case ddi.AccessType:
			for _, v := range r.Values {
				_, err := netip.ParsePrefix(strings.TrimPrefix(v, "!"))
				if _, e := netip.ParseAddr(strings.TrimPrefix(v, "!")); err != nil && e != nil {
					note("The network %q cannot be written to %s.", v, answers)
					continue
				}
				fmt.Fprintln(&clients, v)
			}
		}
	}
	if zones.Len() > 0 {
		out[asks] = []byte("# For forward-zones-file of a PowerDNS Recursor. A plus sign means that these servers\n# are resolvers. All others hold the zone themselves.\n" + zones.String())
		note("%s names the servers of this site as they are now. Correct their addresses if the zones move.", asks)
	}
	if clients.Len() > 0 {
		out[answers] = []byte("# For allow-from-file of a PowerDNS Recursor. These networks may ask it.\n" + clients.String())
	}
}

// plainName tells whether a name can stand in a line of the resolver's file.
func plainName(name string) bool {
	_, ok := dns.IsDomainName(name)
	return ok && name == ddi.CanonicalName(name) && !strings.ContainsAny(name, "\\=#,;+^ ")
}

// parse accepts one value in the standard text format and nothing after it.
func parse(r ddi.Record, value string) (dns.RR, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("line break")
	}
	p := dns.NewZoneParser(strings.NewReader(fmt.Sprintf("%s %d IN %s %s\n", r.Name, r.TTL, r.Type, value)), ".", "")
	rr, ok := p.Next()
	if !ok || p.Err() != nil {
		return nil, errors.New("unreadable value")
	}
	if p.Comment() != "" || dns.TypeToString[rr.Header().Rrtype] != r.Type && fmt.Sprintf("TYPE%d", rr.Header().Rrtype) != r.Type {
		return nil, errors.New("unreadable value")
	}
	return rr, nil
}

func kea(s ddi.Snapshot, own []ddi.Record, out map[string][]byte, note func(string, ...any)) error {
	n := s.Network
	if n.Prefix != s.Scope.Prefix {
		return errors.New("the export has no DHCP subnet for this site")
	}
	family, subnets, name := "Dhcp4", "subnet4", "kea-dhcp4.json"
	if s.Scope.V6() {
		family, subnets, name = "Dhcp6", "subnet6", "kea-dhcp6.json"
	}
	options := []map[string]string{}
	all := ddi.PlainOptions(own)
	maps.Copy(all, n.Options)
	for k, v := range all {
		options = append(options, map[string]string{"name": k, "data": v})
	}
	slices.SortFunc(options, func(a, b map[string]string) int { return strings.Compare(a["name"], b["name"]) })
	pools := []map[string]string{}
	for _, p := range n.Pools {
		if slices.Contains(n.Delegated, p) {
			note("%s is a pool of prefixes for routers. It is not in %s.", p, name)
			continue
		}
		pools = append(pools, map[string]string{"pool": p})
	}
	reservations := []map[string]any{}
	for _, a := range n.Reservations {
		_, noAddress := netip.ParseAddr(a.Address)
		if _, noDevice := s.Scope.Identifier(a.Device); noDevice != nil || noAddress != nil {
			note("A reservation for %q has no plain device identifier and address. It is not in %s.", a.Name+a.Address+a.Device, name)
			continue
		}
		entry := map[string]any{"hw-address": a.Device, "ip-address": a.Address}
		if s.Scope.V6() {
			entry = map[string]any{"duid": a.Device, "ip-addresses": []string{a.Address}}
		}
		if a.Name != "" {
			entry["hostname"] = strings.TrimSuffix(a.Name, ".")
		}
		reservations = append(reservations, entry)
	}
	subnet := map[string]any{"id": s.Scope.SubnetID, "subnet": n.Prefix, "pools": pools, "option-data": options, "reservations": reservations}
	told := map[string]bool{}
	for _, r := range own {
		option := ddi.OptionName(r)
		if option == "" || r.Policy == "" {
			continue
		}
		if _, there := all[option]; there {
			note("The option %s stands in %s, but not completely: %s.", option, name, r.Policy)
			continue
		}
		told[option] = true
		note("The option %s is not in %s: %s. Its data was: %s", option, name, r.Policy, strings.Join(r.Values, " + "))
	}
	if len(n.Relays) > 0 {
		subnet["relay"] = map[string]any{"ip-addresses": n.Relays}
	}
	settings := map[string]any{subnets: []any{subnet}}
	for k, v := range map[string]int{"valid-lifetime": n.Lifetime, "renew-timer": n.Renew, "rebind-timer": n.Rebind} {
		if v > 0 {
			settings[k] = v
		}
	}
	raw, err := json.MarshalIndent(map[string]any{family: settings}, "", "  ")
	if err != nil {
		return err
	}
	out[name] = append(raw, '\n')
	note("%s holds one subnet. Add the interfaces, lease database, control socket and hooks of your server.", name)
	if n.Lifetime == 0 {
		note("The export has no lease time, so %s uses the default of Kea.", name)
	}
	for _, x := range n.Unread {
		option := strings.TrimPrefix(x, "option ")
		if _, there := all[option]; !there && !told[option] {
			note("The DHCP server also had this, and it is not in %s: %s", name, x)
		}
	}
	switch len(n.Leases) {
	case 0:
	case 1:
		note("One lease was seen at the time of the export. It is not in %s. An address without a lease there can still be in use.", name)
	default:
		note("%d leases were seen at the time of the export. They are not in %s. An address without a lease there can still be in use.", len(n.Leases), name)
	}
	for _, c := range n.Classes {
		note("Client class %s is not in %s, because the export does not contain its test.", c.Name, name)
	}
	if n.DDNS {
		note(s.DHCPSource() + " updated DNS by itself. The zone files contain records of leases. Remove them, or rebuild the update service first.")
	}
	if n.HA != nil || s.Peer != nil {
		note("Kea ran as a pair. %s describes one server without its partner.", name)
	}
	if n.Shared != "" {
		note("The subnet belonged to the shared network %s. The other subnets in it are not in %s.", n.Shared, name)
	}
	if s.Scope.V6() {
		note("Prefix delegation and preferred lifetimes are not in %s.", name)
	}
	return nil
}

// netbox writes files for the import pages of NetBox 4, numbered in the order
// in which they must be imported.
func netbox(s ddi.Snapshot, extra []ddi.Assignment, out map[string][]byte, note func(string, ...any)) error {
	if s.Scope.V6() {
		note("No NetBox files. They cover IPv4 plans only.")
		return nil
	}
	const unknown, grey = "Imported from zonectl", "9e9e9e"
	site := netip.MustParsePrefix(s.Scope.Prefix)
	vrf, held := "", []ddi.Occupied{}
	rows := []ddi.IPAMRow{}
	if s.IPAM != nil {
		rows, held = slices.Clone(s.IPAM.Rows), s.IPAM.Occupied
		if rest, ok := strings.CutPrefix(s.IPAM.Routing, "VRF "); ok {
			_, vrf, _ = strings.Cut(rest, " ")
		}
	} else {
		for _, a := range s.Plan {
			rows = append(rows, ddi.IPAMRow{Assignment: a})
		}
	}
	for _, a := range extra {
		rows = append(rows, ddi.IPAMRow{Assignment: a})
	}
	slugs := map[string]string{}
	taken := map[string]bool{}
	slug := func(kind, name string) string {
		if v := slugs[kind+name]; v != "" {
			return v
		}
		base := strings.Trim(strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				return r
			}
			return '-'
		}, strings.ToLower(name)), "-")
		if base == "" {
			base = "name"
		}
		base = base[:min(len(base), 90)]
		v := base
		for i := 2; taken[kind+v]; i++ {
			v = fmt.Sprintf("%s-%d", base, i)
		}
		taken[kind+v], slugs[kind+name] = true, v
		return v
	}
	// Columns for kept fields appear only if a record has a value for them.
	var kept []string
	keep := func(m map[string]string) {
		for k := range m {
			if !slices.Contains(kept, k) {
				kept = append(kept, k)
			}
		}
	}
	for _, r := range rows {
		keep(r.Kept)
	}
	for _, o := range held {
		keep(o.Kept)
	}
	slices.Sort(kept)
	tags := [][]string{{"name", "slug", "color"}}
	tenants := [][]string{{"name", "slug"}}
	devices := [][]string{{"name", "role", "manufacturer", "device_type", "site", "status"}}
	ports := [][]string{{"device", "name", "type"}}
	macs := [][]string{{"mac_address", "device", "interface", "is_primary"}}
	prefixes := [][]string{{"prefix", "vrf", "status"}, {site.String(), vrf, "active"}}
	ranges := [][]string{{"start_address", "end_address", "vrf", "status", "description"}}
	addresses := [][]string{append([]string{"address", "vrf", "tenant", "status", "dns_name", "device", "interface", "tags"}, kept...)}
	seen := map[string]bool{}
	once := func(list *[][]string, key string, row ...string) {
		if !seen[key] {
			seen[key] = true
			*list = append(*list, row)
		}
	}
	values := func(m map[string]string) (out []string) {
		for _, k := range kept {
			out = append(out, m[k])
		}
		return
	}
	mask := func(ip string) string { return fmt.Sprintf("%s/%d", ip, site.Bits()) }
	for _, r := range rows {
		node, port := r.Node, r.Interface
		if node == "" {
			node = strings.TrimSuffix(r.Name, ".")
		}
		if port == "" {
			port = "port"
		}
		// A CSV plan can repeat a name or device. NetBox would refuse the second.
		if r.Node == "" && (seen["device "+node] || seen["mac "+r.Device]) {
			note("The plan repeats %s or %s. The NetBox files contain only its first row.", r.Name, r.Device)
			continue
		}
		once(&tenants, "tenant "+r.Owner, r.Owner, slug("tenant", r.Owner))
		once(&devices, "device "+node, node, unknown, unknown, unknown, unknown, "active")
		once(&ports, "port "+node+"\x00"+port, node, port, "other")
		once(&macs, "mac "+r.Device, r.Device, node, port, "true")
		for _, t := range strings.Fields(r.Tags) {
			once(&tags, "tag "+t, t, slug("tag", t), grey)
		}
		addresses = append(addresses, append([]string{mask(r.Address), vrf, r.Owner, "active", strings.TrimSuffix(r.Name, "."), node, port, strings.Join(strings.Fields(r.Tags), ",")}, values(r.Kept)...))
		if len(r.Unmapped) > 0 {
			note("%s %s had values that zonectl did not read: %s", s.IPAM.Source.System, r.Record(), strings.Join(r.Unmapped, ", "))
		}
	}
	for _, o := range held {
		lo, e1 := netip.ParseAddr(o.First)
		hi, e2 := netip.ParseAddr(o.Last)
		if e1 != nil || e2 != nil || !site.Contains(lo) || !site.Contains(hi) {
			return fmt.Errorf("the export has an unreadable held range: %s", o.Object)
		}
		if p, ok := exact(lo, hi); ok && strings.HasPrefix(o.Object, "prefix/") {
			prefixes = append(prefixes, []string{p.String(), vrf, "reserved"})
			continue
		}
		if lo != hi {
			ranges = append(ranges, []string{mask(o.First), mask(o.Last), vrf, "reserved", ""})
			continue
		}
		addresses = append(addresses, append([]string{mask(o.First), vrf, "", "reserved", strings.TrimSuffix(o.Name, "."), "", "", ""}, values(o.Kept)...))
		note("%s is held in the plan and becomes a reserved address in NetBox. %s Device: %s", o.First, o.Reason, cmp.Or(o.Device, "unknown"))
	}
	if slices.ContainsFunc(kept, func(k string) bool { return strings.HasPrefix(k, "cf_") }) {
		note("Create the custom fields of the cf_ columns in NetBox before you import the addresses.")
	}
	note("NetBox needs a site, role and type for each device, and the export has none. The files use %q for them. A virtual machine becomes a device too.", unknown)
	plain := [][]string{{"name", "slug"}, {unknown, "zonectl-import"}}
	files := []struct {
		name string
		rows [][]string
	}{
		{"tags", tags}, {"tenants", tenants},
		{"vrfs", [][]string{{"name"}}},
		{"sites", [][]string{{"name", "slug", "status"}, {unknown, "zonectl-import", "active"}}},
		{"manufacturers", plain},
		{"device-types", [][]string{{"manufacturer", "model", "slug", "u_height"}, {unknown, unknown, "zonectl-import", "1"}}},
		{"device-roles", [][]string{{"name", "slug", "color"}, {unknown, "zonectl-import", grey}}},
		{"devices", devices}, {"interfaces", ports}, {"mac-addresses", macs},
		{"prefixes", prefixes}, {"ip-ranges", ranges}, {"ip-addresses", addresses},
	}
	if vrf != "" {
		files[2].rows = append(files[2].rows, []string{vrf})
	}
	for i, f := range files {
		if len(f.rows) == 1 {
			continue
		}
		for _, row := range f.rows {
			for n, cell := range row {
				if runs(cell) {
					row[n] = "'" + cell
					note("A spreadsheet would run the text %q in the file of %s as a formula, so an apostrophe stands before it. Remove it in NetBox.", cell, f.name)
				}
			}
		}
		raw, err := table(f.rows)
		if err != nil {
			return err
		}
		out[fmt.Sprintf("netbox/%02d-%s.csv", i+1, f.name)] = raw
	}
	return nil
}

// exact returns the prefix that covers lo to hi and nothing else.
func exact(lo, hi netip.Addr) (netip.Prefix, bool) {
	for bits := lo.BitLen(); bits > 0; bits-- {
		p := netip.PrefixFrom(lo, bits)
		if p.Masked() != p {
			return p, false
		}
		last := p.Addr().AsSlice()
		for i := bits; i < lo.BitLen(); i++ {
			last[i/8] |= 1 << (7 - i%8)
		}
		if end, _ := netip.AddrFromSlice(last); end == hi {
			return p, true
		}
	}
	return netip.Prefix{}, false
}
