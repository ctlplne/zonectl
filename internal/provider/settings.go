// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"
	"zonectl/internal/ddi"
)

// Settings are what changes like a record set but belongs to the resolver or the
// DHCP server and to no zone.
type Settings struct {
	Records []ddi.Record
	DHCP    ddi.DHCPServer
	// Listens names the addresses at which the resolver itself answers.
	Listens []string
	// Problems says by type why a part could not be read. The records of the zones
	// stay usable then.
	Problems map[string]string
}

// Settings reads all of them at once.
func (c Config) Settings(ctx context.Context) Settings {
	out := Settings{Problems: map[string]string{}}
	var mu sync.Mutex
	var wait sync.WaitGroup
	read := func(typ string, get func() ([]ddi.Record, error)) {
		wait.Go(func() {
			list, err := get()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Problems[typ] = err.Error()
			}
			out.Records = append(out.Records, list...)
		})
	}
	if c.Access != nil {
		read(ddi.AccessType, func() ([]ddi.Record, error) {
			r, err := c.Access.read(ctx)
			if err != nil {
				return nil, err
			}
			return []ddi.Record{r}, nil
		})
		read(ddi.ForwardType, func() ([]ddi.Record, error) { return c.Access.forwards(ctx) })
		wait.Go(func() { out.Listens = c.listens(ctx) })
	}
	if c.hasKea() {
		read(ddi.DHCPType, func() (list []ddi.Record, err error) {
			list, out.DHCP, err = c.dhcpSettings(ctx)
			return list, err
		})
	}
	wait.Wait()
	slices.SortStableFunc(out.Records, func(a, b ddi.Record) int {
		return cmp.Or(strings.Compare(a.Type, b.Type), strings.Compare(a.Name, b.Name))
	})
	return out
}

// hasKea tells whether Kea gives out the addresses of this site.
func (c Config) hasKea() bool { return c.Socket != "" && (c.Windows == nil || !c.Windows.DHCP) }

// dhcpSettings reads the settings of this subnet. In a pair it shows those of
// the server that a change reaches last, and names what the other one has set
// differently.
func (c Config) dhcpSettings(ctx context.Context) ([]ddi.Record, ddi.DHCPServer, error) {
	list, server, status, err := c.oneServer(ctx)
	if err != nil {
		return list, server, err
	}
	if status == nil || c.PeerSocket == "" {
		if status != nil && server.Fixed == "" {
			server.Fixed = onlyPair
		}
		return list, server, nil
	}
	theirs, other, partner, err := c.partner().oneServer(ctx)
	switch {
	case err != nil:
		return nil, server, fmt.Errorf("the second server of the pair does not show its settings. %w", err)
	case partner == nil || partner.Member != status.Partner || partner.Partner != status.Member:
		return nil, server, errPair
	}
	if status.Role != "primary" {
		list, server, status, theirs, other, partner = theirs, other, partner, list, server, status
	}
	server.Fixed = cmp.Or(server.Fixed, other.Fixed)
	if server.Fixed == "" && !c.pairManaged {
		server.Fixed = onlyPair
	}
	server.Pair = []string{partner.Member, status.Member}
	server.Apart = apart(list, theirs, server, other)
	return list, server, nil
}

// oneServer reads the settings of the server at the socket, and what its
// configuration says about a pair.
func (c Config) oneServer(ctx context.Context) ([]ddi.Record, ddi.DHCPServer, *ddi.KeaStatus, error) {
	var raw map[string]any
	if err := c.kea(ctx, "config-get", nil, &raw); err != nil {
		return nil, ddi.DHCPServer{}, nil, err
	}
	list, server, err := subnetSettings(raw, c.Scope)
	if err != nil {
		return nil, server, nil, err
	}
	conf, err := keaSections(c.Scope).understand(raw)
	if err != nil {
		return nil, server, nil, err
	}
	status, beat, err := pairOf(conf.Dhcp4.Hooks)
	if err != nil {
		// It can be read all the same. Only changes need a pair that zonectl knows.
		status, server.Fixed = nil, cmp.Or(server.Fixed, otherPair)
	}
	server.Fixed = cmp.Or(server.Fixed, slow(beat))
	return list, server, status, nil
}

// apart names the settings that two servers of a pair do not have in common.
func apart(a, b []ddi.Record, x, y ddi.DHCPServer) []string {
	index := func(list []ddi.Record) map[string]string {
		out := map[string]string{}
		for _, r := range list {
			out[strings.TrimSuffix(r.Name, "."+ddi.DHCPZone)] = ddi.Fingerprint([]any{r.Values, r.Policy})
		}
		return out
	}
	names := map[string]bool{}
	for _, pair := range [][2]map[string]string{{index(a), index(b)}, {x.General, y.General}} {
		for _, side := range [][2]map[string]string{{pair[0], pair[1]}, {pair[1], pair[0]}} {
			for name, value := range side[0] {
				if other, ok := side[1][name]; !ok || other != value {
					names[name] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// half says why the server at the socket must not be changed by itself.
func (c Config) half(raw map[string]any) string {
	conf, err := keaSections(c.Scope).understand(raw)
	if err != nil {
		return err.Error()
	}
	status, _, err := pairOf(conf.Dhcp4.Hooks)
	switch {
	case err != nil:
		return otherPair
	case status != nil && c.PeerSocket == "":
		return onlyPair
	}
	return ""
}

const otherPair = "zonectl changes only servers that work alone or as a pair in the mode hot-standby or load-balancing"

const onlyPair = "this server belongs to a redundant pair. zonectl changes both servers together, and needs PeerSocket for that in Provider and in Execution"

// number returns a whole number of a Kea configuration as text.
func number(v any) (string, bool) {
	n, ok := v.(float64)
	return strconv.FormatInt(int64(n), 10), ok && n == float64(int64(n))
}

func texts(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// levels returns the parts of a configuration that decide about one subnet, the
// most general one first.
func levels(raw map[string]any, scope ddi.Scope) ([]map[string]any, error) {
	sub, _, err := configParts(raw, scope)
	if err != nil {
		return nil, err
	}
	names := keaSections(scope)
	cfg := raw[names.root].(map[string]any)
	out := []map[string]any{cfg}
	networks, _ := cfg["shared-networks"].([]any)
	for _, n := range networks {
		m := n.(map[string]any)
		subs, _ := m[names.subnets].([]any)
		if slices.ContainsFunc(subs, func(x any) bool { return x.(map[string]any)["id"] == float64(scope.SubnetID) }) {
			out = append(out, m)
		}
	}
	return append(out, sub), nil
}

// subnetSettings reads what this subnet has of its own, and in general what
// applies where it has nothing.
func subnetSettings(raw map[string]any, scope ddi.Scope) ([]ddi.Record, ddi.DHCPServer, error) {
	server := ddi.DHCPServer{General: map[string]string{}, Reserved: map[string]string{}, Special: map[string]string{}}
	parts, err := levels(raw, scope)
	if err != nil {
		return nil, server, err
	}
	cfg, sub := parts[0], parts[len(parts)-1]
	server.Fixed = fixed(raw, cfg)
	space := strings.ToLower(keaSections(scope).root)
	for _, level := range parts[:len(parts)-1] {
		for name, key := range ddi.DHCPTimes {
			if n, ok := number(level[key]); ok {
				server.General[name] = n
			}
		}
		for _, o := range options(level, space) {
			if o.rule == "" {
				server.General[o.name] = o.data
			}
		}
	}
	reservations, _ := sub["reservations"].([]any)
	for _, x := range reservations {
		m, _ := x.(map[string]any)
		name, _ := m["hostname"].(string)
		address, _ := m["ip-address"].(string)
		for _, a := range append(texts(m["ip-addresses"]), address) {
			if ip, err := netip.ParseAddr(a); err == nil {
				server.Reserved[ip.String()] = name
			}
		}
	}
	var out []ddi.Record
	add := func(name, rule string, values ...string) {
		slices.Sort(values)
		out = append(out, ddi.Record{Zone: ddi.DHCPZone, Name: name + "." + ddi.DHCPZone, Type: ddi.DHCPType, Values: values, Policy: rule})
	}
	for _, kind := range []struct {
		list, name string
		known      []string
		text       func(map[string]any) (string, error)
	}{
		{"pools", ddi.PoolName, []string{"pool"}, func(m map[string]any) (string, error) {
			text, _ := m["pool"].(string)
			return ddi.PoolText(text)
		}},
		{"pd-pools", ddi.BlockName, []string{"prefix", "prefix-len", "delegated-len"}, func(m map[string]any) (string, error) {
			at, _ := m["prefix"].(string)
			bits, _ := number(m["prefix-len"])
			part, _ := number(m["delegated-len"])
			p, err := netip.ParsePrefix(at + "/" + bits)
			n, e := strconv.Atoi(part)
			if err != nil || e != nil {
				return "", errors.New("unreadable block")
			}
			return ddi.BlockText(p, n), nil
		}},
	} {
		list, _ := sub[kind.list].([]any)
		var values []string
		rule := ""
		for _, x := range list {
			m, _ := x.(map[string]any)
			text, err := kind.text(m)
			if err != nil {
				return nil, server, errors.New("a pool of this subnet cannot be read")
			}
			values = append(values, text)
			for key, v := range m {
				if !slices.Contains(kind.known, key) && !nothing(v) {
					rule = "one of them has settings of its own"
				}
			}
		}
		if len(values) > 0 {
			add(kind.name, rule, values...)
		}
	}
	// Kea lists the general times again in every subnet.
	for name, key := range ddi.DHCPTimes {
		if n, ok := number(sub[key]); ok && n != server.General[name] {
			add(name, "", n)
		}
	}
	seen := map[string]int{}
	for _, o := range options(sub, space) {
		if at, twice := seen[o.name]; twice {
			out[at].Policy = "the subnet has it several times"
			out[at].Values = append(out[at].Values, o.data)
			continue
		}
		seen[o.name] = len(out)
		add(o.name, o.rule, o.data)
		if o.entry["always-send"] == true {
			server.Special[o.name] = "the server sends it to devices that do not ask for it as well (always-send)"
		}
		if defined(cfg, o.name, space) {
			server.Special[o.name] = "it needs its definition from option-def of the server"
		}
	}
	return out, server, nil
}

// defined tells whether somebody defined an option in this configuration. Without
// that, no other server knows its name.
func defined(cfg map[string]any, name, space string) bool {
	list, _ := cfg["option-def"].([]any)
	return slices.ContainsFunc(list, func(x any) bool {
		m, _ := x.(map[string]any)
		in, _ := m["space"].(string)
		return m["name"] == name && (in == "" || in == space)
	})
}

// nothing tells whether a setting is present but empty.
func nothing(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case bool:
		return !x
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// fixed says why zonectl must not write this configuration.
func fixed(raw, cfg map[string]any) string {
	control, _ := cfg["config-control"].(map[string]any)
	if !nothing(control["config-databases"]) {
		return "Kea keeps a part of its configuration in a database"
	}
	if masked(raw) {
		return errMasked.Error()
	}
	return ""
}

type keaOption struct {
	entry            map[string]any
	name, data, rule string // rule says why zonectl leaves it alone
	classes          []string
	never            bool
}

// options lists the options of one level.
func options(level map[string]any, space string) []keaOption {
	list, _ := level["option-data"].([]any)
	var out []keaOption
	for _, x := range list {
		entry, _ := x.(map[string]any)
		o := keaOption{entry: entry}
		o.name, _ = entry["name"].(string)
		o.data, _ = entry["data"].(string)
		o.classes, o.never = texts(entry["client-classes"]), entry["never-send"] == true
		in, _ := entry["space"].(string)
		switch code, _ := number(entry["code"]); {
		case in != "" && in != space:
			o.name, o.rule = in+"/"+cmp.Or(o.name, code), "it belongs to the option space "+in
		case o.name == "":
			o.name, o.rule = "option-"+code, "it has only a number"
		case entry["csv-format"] == false:
			o.rule = "it holds raw bytes"
		case o.never || len(o.classes) > 0:
			o.rule = "only some devices get it"
		default:
			o.data = ddi.OptionText(o.name, o.data)
		}
		out = append(out, o)
	}
	return out
}

// Given reads the subnet with its leases, and the level at which each option
// stands.
func (c Config) Given(ctx context.Context) (out ddi.Given, err error) {
	if c.Windows != nil && c.Windows.DHCP {
		win := c.windows(ctx)
		if out.Network, err = win.network(c.Scope); err != nil {
			return out, err
		}
		own := ddi.DHCPLevel{Kind: "subnet"}
		for _, name := range slices.Sorted(maps.Keys(out.Network.Options)) {
			own.Options = append(own.Options, ddi.DHCPOption{Name: name, Data: out.Network.Options[name]})
		}
		out.Levels = []ddi.DHCPLevel{own}
		out.Network.Leases, err = win.leases(c.Scope)
		return out, err
	}
	var raw map[string]any
	if err = c.kea(ctx, "config-get", nil, &raw); err != nil {
		return out, err
	}
	_, server, err := subnetSettings(raw, c.Scope)
	if err != nil {
		return out, err
	}
	out.General = server.General
	parts, err := levels(raw, c.Scope)
	if err != nil {
		return out, err
	}
	space := strings.ToLower(keaSections(c.Scope).root)
	add := func(kind string, name any, level map[string]any) {
		x := ddi.DHCPLevel{Kind: kind}
		if kind == "reservation" {
			id := "hw-address"
			if c.Scope.V6() {
				id = "duid"
			}
			text, _ := level[id].(string)
			x.Device = plainIdentifier(text)
		}
		x.Name, _ = name.(string)
		for _, o := range options(level, space) {
			note := o.rule
			if len(o.classes) > 0 || o.never {
				note = ""
			}
			x.Options = append(x.Options, ddi.DHCPOption{Name: o.name, Data: o.data, Note: note, Classes: o.classes, Never: o.never})
		}
		if len(x.Options) > 0 {
			out.Levels = append(out.Levels, x)
		}
	}
	each := func(list any, use func(map[string]any)) {
		all, _ := list.([]any)
		for _, x := range all {
			if m, ok := x.(map[string]any); ok {
				use(m)
			}
		}
	}
	cfg, sub := parts[0], parts[len(parts)-1]
	each(sub["reservations"], func(m map[string]any) {
		at := m["ip-address"]
		if list := texts(m["ip-addresses"]); len(list) > 0 {
			at = list[0]
		}
		add("reservation", at, m)
	})
	each(sub["pools"], func(m map[string]any) { add("pool", m["pool"], m) })
	add("subnet", "", sub)
	if len(parts) == 3 {
		add("network", parts[1]["name"], parts[1])
	}
	each(cfg["client-classes"], func(m map[string]any) { add("class", m["name"], m) })
	add("general", "", cfg)
	if out.Network, err = c.network(ctx, raw); err == nil {
		out.Network.Leases, err = c.Leases(ctx)
	}
	return out, err
}

// with returns the whole configuration as a change leaves it. It fails with
// ErrPrerequisite if the subnet is in any other state than before the change.
func (c Config) with(ctx context.Context, list []ddi.SetChange) (raw map[string]any, digest string, err error) {
	if err = c.kea(ctx, "config-get", nil, &raw); err != nil {
		return nil, "", err
	}
	digest = ddi.Fingerprint(raw)
	now, server, err := subnetSettings(raw, c.Scope)
	if err != nil {
		return nil, "", err
	}
	if server.Fixed != "" {
		return nil, "", Refusal{Reason: server.Fixed}
	}
	if why := c.half(raw); why != "" {
		return nil, "", Refusal{Reason: why}
	}
	if left, err := ddi.Remaining(list, now); err != nil || len(left) != len(list) {
		return nil, "", ErrPrerequisite
	}
	sub, _, err := configParts(raw, c.Scope)
	if err != nil {
		return nil, "", err
	}
	space := strings.ToLower(keaSections(c.Scope).root)
	for _, s := range list {
		var values []string
		if s.After != nil {
			values = s.After.Values
		}
		if err := set(sub, strings.TrimSuffix(s.Name, "."+ddi.DHCPZone), space, values); err != nil {
			return nil, "", err
		}
	}
	return raw, digest, nil
}

// set writes one setting into the subnet. Without values the subnet has none of
// its own any more.
func set(sub map[string]any, name, space string, values []string) error {
	if key := ddi.DHCPTimes[name]; key != "" {
		// Kea lists the same time again as the least and the most, and would then
		// refuse any other one.
		for _, limit := range []string{"min-" + key, "max-" + key} {
			if sub[limit] == sub[key] {
				delete(sub, limit)
			}
		}
		delete(sub, key)
		if len(values) == 1 {
			n, err := strconv.ParseInt(values[0], 10, 64)
			if err != nil {
				return errors.New("unusable time")
			}
			sub[key] = n
		}
		return nil
	}
	switch name {
	case ddi.PoolName:
		pools := []any{}
		for _, v := range values {
			pools = append(pools, map[string]any{"pool": v})
		}
		sub["pools"] = pools
		return nil
	case ddi.BlockName:
		blocks := []any{}
		for _, v := range values {
			p, n, err := ddi.Block6(v)
			if err != nil {
				return err
			}
			blocks = append(blocks, map[string]any{"prefix": p.Addr().String(), "prefix-len": p.Bits(), "delegated-len": n})
		}
		sub["pd-pools"] = blocks
		return nil
	}
	entry := map[string]any{"name": name, "space": space}
	kept := []any{}
	for _, o := range options(sub, space) {
		if o.name == name {
			entry = maps.Clone(o.entry) // with what somebody chose for it besides
			continue
		}
		kept = append(kept, o.entry)
	}
	if len(values) == 1 {
		entry["data"] = values[0]
		kept = append(kept, entry)
	}
	sub["option-data"] = kept
	return nil
}

// has tells whether a server already has every setting as a change wants it. It
// fails if the server has anything else than before or after the change.
func (c Config) has(ctx context.Context, list []ddi.SetChange) (bool, error) {
	now, _, _, err := c.oneServer(ctx)
	if err != nil {
		return false, err
	}
	left, err := ddi.Remaining(list, now)
	if err != nil || len(left) > 0 && len(left) < len(list) {
		return false, ErrPrerequisite
	}
	return len(left) == 0, nil
}

// turn picks the server of a pair at which a change of settings goes on. The
// primary one comes last.
func (c Config) turn(ctx context.Context, list []ddi.SetChange) (Config, error) {
	if c.PeerSocket == "" {
		return c, nil
	}
	_, _, status, err := c.oneServer(ctx)
	if err != nil {
		return c, err
	}
	if status == nil {
		return c, Refusal{Reason: onlyPair}
	}
	second := c
	if status.Role == "primary" {
		second = c.partner()
	}
	done, err := second.has(ctx, list)
	if done {
		return second.partner(), err
	}
	return second, err
}

// Try lets the DHCP servers look at a change without using it.
func (c Config) Try(ctx context.Context, list []ddi.SetChange) error {
	sides := []Config{c}
	if c.PeerSocket != "" {
		sides = append(sides, c.partner())
	}
	for _, side := range sides {
		if done, err := side.has(ctx, list); done || err != nil {
			if err != nil {
				return err
			}
			continue // The other server of the pair has it already.
		}
		if _, _, err := side.tested(ctx, list); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) tested(ctx context.Context, list []ddi.SetChange) (map[string]any, string, error) {
	raw, digest, err := c.with(ctx, list)
	if err != nil {
		return nil, "", err
	}
	delete(raw, "hash")
	return raw, digest, c.kea(ctx, "config-test", raw, nil)
}

// changeDHCP writes the settings to one server. For a pair it is called twice.
func (c Config) changeDHCP(ctx context.Context, list []ddi.SetChange) error {
	c, err := c.turn(ctx, list)
	if err != nil {
		return err
	}
	raw, digest, err := c.tested(ctx, list)
	if err == nil && c.PeerSocket != "" {
		partner, done := c.partner(), false
		if done, err = partner.has(ctx, list); err == nil && !done {
			_, _, err = partner.tested(ctx, list)
		}
	}
	// Only a server that answered has refused something.
	var no keaRefusal
	if errors.As(err, &no) {
		return Refusal{Reason: err.Error()}
	} else if err != nil {
		return err
	}
	err = c.covered(ctx, func() error { return c.setConfig(ctx, raw, digest) })
	if errors.Is(err, errMoved) {
		return ErrPrerequisite
	}
	return err
}

// compare tells whether a setting is as a change wants it.
func compare(s ddi.SetChange, now []ddi.Record, err error) SetAnswer {
	out := SetAnswer{Name: s.Name, Type: s.Type, Values: []string{}}
	if err != nil {
		out.Problem = err.Error()
		return out
	}
	for _, r := range now {
		if r.Name == s.Name && r.Type == s.Type {
			out.Values = r.Values
		}
	}
	out.State = "other"
	if left, err := ddi.Remaining([]ddi.SetChange{s}, now); err == nil {
		out.State = map[int]string{0: "new", 1: "old"}[len(left)]
	}
	return out
}

type resolverZone struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Type    string   `json:"type,omitempty"`
	Servers []string `json:"servers"`
	Recurse bool     `json:"recursion_desired"`
}

func (z resolverZone) forwarded() bool { return strings.EqualFold(z.Kind, "Forwarded") }

func (r ResolverAPI) zones(ctx context.Context) (list []resolverZone, err error) {
	return list, r.call(ctx, http.MethodGet, "/zones", nil, &list)
}

func (r ResolverAPI) forwards(ctx context.Context) ([]ddi.Record, error) {
	list, err := r.zones(ctx)
	return forwarded(list), err
}

func forwarded(list []resolverZone) []ddi.Record {
	var out []ddi.Record
	for _, z := range list {
		if !z.forwarded() {
			continue
		}
		kind := map[bool]string{false: "authority ", true: "resolver "}[z.Recurse]
		x := ddi.Record{Zone: ddi.AccessName, Name: ddi.CanonicalName(z.Name), Type: ddi.ForwardType}
		for _, s := range z.Servers {
			x.Values = append(x.Values, kind+s)
		}
		slices.Sort(x.Values)
		out = append(out, x)
	}
	return out
}

// zonePath writes the name of a zone as the resolver wants it in an address.
func zonePath(name string) string {
	if name == "." {
		return "/zones/=2E"
	}
	var b strings.Builder
	for _, c := range []byte(name) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "=%02X", c)
		}
	}
	return "/zones/" + b.String()
}

// private holds the reverse zones that a resolver answers itself until somebody
// gives it servers for them.
var private = func() []string {
	out := []string{"10.in-addr.arpa.", "127.in-addr.arpa.", "168.192.in-addr.arpa."}
	for n := 16; n < 32; n++ {
		out = append(out, fmt.Sprintf("%d.172.in-addr.arpa.", n))
	}
	return out
}()

// changeForward lets the resolver ask other servers for a zone. Its interface has
// no condition, so it reads again right before, and relies on the exclusive grant
// for the moment in between.
//
// The Recursor writes a file for each such zone first and loads it then. If it
// cannot load the file, the file stays, and the Recursor does not start with it
// again. So a new zone begins with the kind that loads more surely, every step is
// read back, and what did not load is taken away.
func (r ResolverAPI) changeForward(ctx context.Context, s ddi.SetChange) error {
	list, err := r.zones(ctx)
	if err != nil {
		return err
	}
	live := forwarded(list)
	if left, err := ddi.Remaining([]ddi.SetChange{s}, live); (err != nil || len(left) != 1) && !s.Half(live) {
		return ErrPrerequisite
	}
	path := zonePath(s.Name)
	loaded := func(want *ddi.SetState) error {
		now, err := r.forwards(ctx)
		if err != nil {
			return err
		}
		if left, err := ddi.Remaining([]ddi.SetChange{{Zone: s.Zone, Name: s.Name, Type: s.Type, After: want}}, now); err != nil || len(left) > 0 {
			return errStillOld
		}
		return nil
	}
	if s.After == nil {
		if err = r.call(ctx, http.MethodDelete, path, nil, nil); err != nil {
			return err
		}
		if err = loaded(nil); errors.Is(err, errStillOld) {
			return Refusal{Reason: "the resolver keeps " + s.Name + ", because its own configuration names it as well"}
		}
		return err
	}
	zone := func(x *ddi.SetState) resolverZone {
		z := resolverZone{Name: s.Name, Kind: "Forwarded", Type: "Zone"}
		for _, v := range x.Values {
			kind, server, _ := strings.Cut(v, " ")
			z.Recurse = kind == "resolver"
			z.Servers = append(z.Servers, server)
		}
		return z
	}
	there := slices.IndexFunc(list, func(z resolverZone) bool { return ddi.CanonicalName(z.Name) == s.Name })
	if there >= 0 && !list[there].forwarded() && !slices.Contains(private, s.Name) {
		return Refusal{Reason: "the resolver holds the zone " + s.Name + " itself"}
	}
	want := zone(s.After)
	first := want
	first.Recurse = first.Recurse && slices.ContainsFunc(list, func(z resolverZone) bool { return z.forwarded() && z.Recurse })
	if there < 0 {
		// Only here can a file stay that nothing in the interface removes. Repeating
		// the step writes and loads it again.
		var no Refusal
		if err = r.call(ctx, http.MethodPost, "/zones", first, nil); errors.As(err, &no) && strings.Contains(no.Reason, "Could not find domain") {
			return Refusal{Reason: notLoaded + ". Until then, the file zone-" + strings.TrimPrefix(path, "/zones/") + ".conf in its api-config-dir keeps it from starting. Add the lines and repeat this step, or remove the file"}
		} else if err != nil {
			return err
		}
	}
	if there >= 0 || first.Recurse != want.Recurse {
		if err = r.call(ctx, http.MethodPut, path, want, nil); err != nil {
			return err
		}
	}
	if err = loaded(s.After); !errors.Is(err, errStillOld) {
		return err
	}
	// Back to what the resolver can load.
	if s.Before == nil {
		err = r.call(ctx, http.MethodDelete, path, nil, nil)
	} else {
		err = r.call(ctx, http.MethodPut, path, zone(s.Before), nil)
	}
	if err != nil {
		return err
	}
	return Refusal{Reason: notLoaded}
}

var errStillOld = errors.New("the resolver works with something else")

const notLoaded = "the resolver could not load the new zone. Its configuration needs the lines forward-zones= and forward-zones-recurse=, which may be empty"

// follows tells whether the resolver has a forwarded zone and gets answers for it.
func (c Config) follows(ctx context.Context, s ddi.SetChange) SetAnswer {
	now, err := c.Access.forwards(ctx)
	out := compare(s, now, err)
	if out.State != "new" || s.After == nil {
		return out
	}
	if _, err := c.askSet(ctx, c.Resolver, s.Name, dns.TypeSOA); err != nil {
		out.State, out.Problem = "", "the resolver has these servers, but gets no usable answer from them: "+err.Error()
		if strings.Contains(err.Error(), "SERVFAIL") {
			out.Problem += ". Check that they answer. If the zone exists only in your network, a resolver that validates needs an exception for it in its own configuration"
		}
	}
	return out
}

// Forget removes a name and everything below it from the cache of the resolver.
func (r ResolverAPI) Forget(ctx context.Context, name string) (int, error) {
	var out struct{ Count int }
	err := r.call(ctx, http.MethodPut, "/cache/flush?subtree=true&domain="+url.QueryEscape(name), nil, &out)
	return out.Count, err
}
