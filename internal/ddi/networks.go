// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The network plan names every network of an organization: its routing domain
// and VLAN, who looks after it and who may divide it further. It records intent.
// No DNS or DHCP server reads it.

// Kinds of entries in the network plan.
const (
	RoutingDomain = "domain"    // one address space. Another one may use the same prefixes
	Container     = "container" // space that is divided further
	Subnet        = "network"   // one network with devices
	KeptFree      = "reserved"  // space that nobody may use
)

const (
	maxParts      = 256 // of one split
	maxNetFields  = 30
	maxNetMembers = 50
	shownSteps    = 20 // before a summary only counts them
)

// Block is one entry of the network plan. The entry of a routing domain itself
// has no prefix.
type Block struct {
	Domain, Prefix    string
	Kind, Name, Owner string
	VLAN              int    `json:",omitempty"`
	Group             string `json:",omitempty"` // the switches that share this VLAN number
	// Team may ask for changes inside this entry, and Reviewers may approve them.
	Team      []string          `json:",omitempty"`
	Reviewers []string          `json:",omitempty"`
	Fields    map[string]string `json:",omitempty"`
	Note      string            `json:",omitempty"`
}

// Label names an entry for people.
func (b Block) Label() string {
	if b.Prefix == "" {
		return "routing domain " + b.Domain
	}
	return b.Prefix + " in " + b.Domain
}

func (b Block) prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(b.Prefix)
	return p
}

var netField = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)

// plainText accepts one line of printable text without spaces around it. A
// single hyphen means nothing in a change sheet, so it cannot be a value.
func plainText(s string, size int) bool {
	return s != "-" && len(s) <= size && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (b Block) validate() error {
	if b.Domain == "" || !plainText(b.Domain, 63) {
		return errors.New("a routing domain needs a name of up to 63 characters")
	}
	if (b.Kind == RoutingDomain) != (b.Prefix == "") {
		return errors.New("only the entry of a routing domain itself has no prefix")
	}
	if b.Prefix != "" {
		if p, err := network(b.Prefix); err != nil || p.String() != b.Prefix {
			return errors.New("use a network prefix with all host bits clear")
		}
	}
	if !slices.Contains([]string{RoutingDomain, Container, Subnet, KeptFree}, b.Kind) {
		return errors.New("the kind is domain, container, network or reserved")
	}
	if !plainText(b.Name, 100) || !plainText(b.Owner, 100) || !plainText(b.Group, 60) || !plainText(b.Note, 500) {
		return errors.New("a name, owner, VLAN group or note is too long or has a line break")
	}
	if b.VLAN < 0 || b.VLAN > 4094 || b.VLAN > 0 && b.Kind != Subnet || b.VLAN == 0 && b.Group != "" {
		return errors.New("a VLAN is a number from 1 to 4094 and belongs to a network")
	}
	if len(b.Team)+len(b.Reviewers) > 0 && b.Kind != Container && b.Kind != RoutingDomain {
		return errors.New("only a routing domain or container can be handed to a team")
	}
	for _, list := range [][]string{b.Team, b.Reviewers} {
		if len(list) > maxNetMembers {
			return fmt.Errorf("a team has up to %d members. Use a group of your sign-in service for more", maxNetMembers)
		}
		for _, who := range list {
			if who == "" || !plainText(who, 200) || strings.Contains(who, "|") {
				return errors.New("a team member is a user ID or group:NAME")
			}
		}
	}
	if len(b.Fields) > maxNetFields {
		return fmt.Errorf("an entry has up to %d custom fields", maxNetFields)
	}
	for k, v := range b.Fields {
		if !netField.MatchString(k) || v == "" || !plainText(v, 200) || strings.Contains(v, "|") {
			return errors.New("a custom field has a short name and one line of up to 200 characters without |")
		}
	}
	return nil
}

type netEntry struct {
	p netip.Prefix // not valid for the routing domain itself
	b Block
}

// Networks holds the plan. The entries of a routing domain are sorted, so each
// one follows those that contain it.
type Networks struct{ domains map[string][]netEntry }

func (n Networks) clone() Networks {
	out := Networks{map[string][]netEntry{}}
	for d, list := range n.domains {
		out.domains[d] = slices.Clone(list)
	}
	return out
}

func (n Networks) names() []string { return slices.Sorted(maps.Keys(n.domains)) }

// Blocks lists every entry, containers before what they hold.
func (n Networks) Blocks() []Block {
	out := []Block{}
	for _, d := range n.names() {
		for _, e := range n.domains[d] {
			out = append(out, e.b)
		}
	}
	return out
}

func (n Networks) find(domain string, p netip.Prefix) (int, bool) {
	return slices.BinarySearchFunc(n.domains[domain], p, func(e netEntry, p netip.Prefix) int { return e.p.Compare(p) })
}

func (n Networks) get(domain string, p netip.Prefix) (Block, bool) {
	i, ok := n.find(domain, p)
	if !ok {
		return Block{}, false
	}
	return n.domains[domain][i].b, true
}

func (n Networks) put(b Block) {
	p := b.prefix()
	i, ok := n.find(b.Domain, p)
	if ok {
		n.domains[b.Domain][i].b = b
		return
	}
	n.domains[b.Domain] = slices.Insert(n.domains[b.Domain], i, netEntry{p, b})
}

func (n Networks) drop(b Block) {
	if i, ok := n.find(b.Domain, b.prefix()); ok {
		n.domains[b.Domain] = slices.Delete(n.domains[b.Domain], i, i+1)
	}
	if len(n.domains[b.Domain]) == 0 {
		delete(n.domains, b.Domain)
	}
}

// inside returns the entry itself, if there is one, and all entries within it.
func (n Networks) inside(domain string, p netip.Prefix) []netEntry {
	list := n.domains[domain]
	if !p.IsValid() {
		return list
	}
	from, _ := n.find(domain, p)
	list = list[from:]
	to, _ := slices.BinarySearchFunc(list, p, func(e netEntry, p netip.Prefix) int {
		if p.Contains(e.p.Addr()) {
			return -1
		}
		return 1
	})
	return list[:to]
}

// above returns the entries that contain a prefix, the closest one first. The
// routing domain itself comes last.
func (n Networks) above(domain string, p netip.Prefix) []Block {
	var out []Block
	if !p.IsValid() {
		return nil
	}
	for bits := p.Bits() - 1; bits >= 0; bits-- {
		if b, ok := n.get(domain, netip.PrefixFrom(p.Addr(), bits).Masked()); ok {
			out = append(out, b)
		}
	}
	if b, ok := n.get(domain, netip.Prefix{}); ok {
		out = append(out, b)
	}
	return out
}

// direct returns the entries straight below a prefix, without what they hold.
func (n Networks) direct(domain string, p netip.Prefix) []*netEntry {
	var out []*netEntry
	list := n.inside(domain, p)
	for i := range list {
		e := &list[i]
		if e.p == p || len(out) > 0 && out[len(out)-1].p.Overlaps(e.p) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// check applies the rules that concern more than one entry.
func (n Networks) check() error {
	vlans := map[[2]string]string{}
	for _, d := range n.names() {
		var open []netEntry
		for _, e := range n.domains[d] {
			if err := e.b.validate(); err != nil {
				return fmt.Errorf("%s: %w", e.b.Label(), err)
			}
			for len(open) > 0 && open[len(open)-1].p.IsValid() && !open[len(open)-1].p.Overlaps(e.p) {
				open = open[:len(open)-1]
			}
			if len(open) == 0 && e.p.IsValid() {
				return fmt.Errorf("the routing domain %s is not in the plan yet. Add it first, with the kind domain and no prefix", d)
			}
			if len(open) > 0 {
				switch up := open[len(open)-1].b; up.Kind {
				case Subnet:
					return fmt.Errorf("%s lies inside the network %s. Split that network, or make it a container", e.b.Prefix, up.Prefix)
				case KeptFree:
					return fmt.Errorf("%s lies inside %s, which is reserved", e.b.Prefix, up.Prefix)
				}
			}
			open = append(open, e)
			if e.b.VLAN > 0 {
				key := [2]string{e.b.Group, strconv.Itoa(e.b.VLAN)}
				if old, ok := vlans[key]; ok && old != d {
					return Hidden{fmt.Sprintf("VLAN %d%s would carry networks of two routing domains, %s and %s", e.b.VLAN, inGroup(e.b.Group), old, d),
						fmt.Sprintf("VLAN %d%s already carries another network. Ask the network team", e.b.VLAN, inGroup(e.b.Group))}
				}
				vlans[key] = d
			}
		}
	}
	return nil
}

// twins refuses two routing domains or VLAN groups whose names differ only in
// upper and lower case. They would count as two, and people would mean one.
func (n Networks) twins() error {
	seen := map[string]string{}
	twin := func(kind, name string) error {
		key := kind + strings.ToLower(name)
		if old, ok := seen[key]; ok && old != name {
			return Hidden{fmt.Sprintf("the %s %s and %s differ only in upper and lower case. Use one spelling", kind, old, name),
				fmt.Sprintf("the %s %s is already in use with another spelling. Ask the network team", kind, name)}
		}
		seen[key] = name
		return nil
	}
	for _, d := range n.names() {
		if err := twin("routing domains", d); err != nil {
			return err
		}
		for _, e := range n.domains[d] {
			if e.b.Group != "" {
				if err := twin("VLAN groups", e.b.Group); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Hidden is a problem whose full text names entries that not everyone may see.
type Hidden struct{ full, Public string }

func (h Hidden) Error() string { return h.full }

func inGroup(group string) string {
	if group == "" {
		return ""
	}
	return " of " + group
}

func halves(p netip.Prefix) (low, high netip.Prefix) {
	bits := p.Bits()
	low = netip.PrefixFrom(p.Addr(), bits+1)
	if p.Addr().Is4() {
		b := p.Addr().As4()
		b[bits/8] |= 0x80 >> (bits % 8)
		return low, netip.PrefixFrom(netip.AddrFrom4(b), bits+1)
	}
	b := p.Addr().As16()
	b[bits/8] |= 0x80 >> (bits % 8)
	return low, netip.PrefixFrom(netip.AddrFrom16(b), bits+1)
}

// gaps returns what is left of a prefix, in the fewest possible pieces. taken is
// sorted and lies inside it, and no two of its entries overlap.
func gaps(p netip.Prefix, taken []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	var walk func(netip.Prefix)
	walk = func(p netip.Prefix) {
		switch {
		case len(taken) == 0 || !p.Overlaps(taken[0]):
			out = append(out, p)
		case taken[0] == p:
			taken = taken[1:]
		default:
			low, high := halves(p)
			walk(low)
			walk(high)
		}
	}
	walk(p)
	return out
}

// free returns the unused pieces of a container. held are networks that open
// requests already ask for.
func (n Networks) free(domain string, p netip.Prefix, held []Block) []netip.Prefix {
	var taken []netip.Prefix
	for _, e := range n.direct(domain, p) {
		taken = append(taken, e.p)
	}
	for _, h := range held {
		if q := h.prefix(); h.Domain == domain && q.IsValid() && p.Overlaps(q) {
			if q.Bits() <= p.Bits() {
				return nil
			}
			taken = append(taken, q)
		}
	}
	slices.SortFunc(taken, netip.Prefix.Compare)
	var apart []netip.Prefix
	for _, t := range taken {
		if len(apart) == 0 || !apart[len(apart)-1].Overlaps(t) {
			apart = append(apart, t)
		}
	}
	return gaps(p, apart)
}

// finder looks for free space. It remembers the free pieces of a container while
// one line after the other takes the next network from it, because a plan can
// have many thousand entries.
type finder struct {
	held   []Block
	free   map[string][]netip.Prefix // by routing domain and container
	looked int
}

// maxLooks limits how often one sheet can have all free space worked out again.
const maxLooks = 200

var errTooManyLooks = errors.New("this sheet looks for free space too often between other changes. Put its lines with next together, or load it in parts")

// Count the searches a valid sheet would require before copying the plan or
// scanning any addresses. As in step, each non-next line resets the cache.
// Consecutive requests for one container share a search even if lengths differ.
func checkSearchCount(steps []NetStep) error {
	if len(steps) <= maxLooks {
		return nil
	}
	type container struct {
		domain string
		prefix netip.Prefix
	}
	seen := make(map[container]bool)
	count := 0
	for _, s := range steps {
		if s.Action != "next" {
			clear(seen)
			continue
		}
		p, err := network(s.Prefix)
		if err != nil {
			return nil // Let step report the invalid prefix in context.
		}
		key := container{s.Domain, p}
		if !seen[key] {
			seen[key] = true
			count++
			if count > maxLooks {
				return fmt.Errorf("line %d: %w", s.Line, errTooManyLooks)
			}
		}
	}
	return nil
}

// next picks the smallest free piece that is large enough, so that larger ones
// stay whole. Among equal ones it takes the lowest. Without a result, nothing is
// free.
func (f *finder) next(n Networks, domain string, p netip.Prefix, bits int) (netip.Prefix, error) {
	key := domain + " " + p.String()
	list, ok := f.free[key]
	if !ok {
		if f.looked++; f.looked > maxLooks {
			return netip.Prefix{}, errTooManyLooks
		}
		list = n.free(domain, p, f.held)
	}
	best := -1
	for i, g := range list {
		if g.Bits() <= bits && (best < 0 || g.Bits() > list[best].Bits()) {
			best = i
		}
	}
	if best < 0 {
		return netip.Prefix{}, nil
	}
	// The network comes from the start of the piece. The rest of it stays free.
	var rest []netip.Prefix
	piece := list[best]
	for piece.Bits() < bits {
		low, high := halves(piece)
		piece, rest = low, append(rest, high)
	}
	slices.Reverse(rest)
	if f.free == nil {
		f.free = map[string][]netip.Prefix{}
	}
	f.free[key] = slices.Concat(list[:best], rest, list[best+1:])
	return piece, nil
}

// Space describes how much of a container is still free.
type Space struct {
	Size    string `json:",omitempty"` // number of addresses
	Free    string `json:",omitempty"`
	Largest string `json:",omitempty"` // the largest free piece
	Percent int    // the share of a container that is given to other entries
}

// Space counts what is left of an entry. Only containers have free space.
func (n Networks) Space(b Block) Space {
	p := b.prefix()
	if !p.IsValid() {
		return Space{}
	}
	out := Space{Size: span(p).String()}
	if b.Kind != Container {
		return out
	}
	left, share, largest := new(big.Int), 0.0, netip.Prefix{}
	for _, g := range n.free(b.Domain, p, nil) {
		left.Add(left, span(g))
		share += math.Exp2(float64(p.Bits() - g.Bits()))
		if !largest.IsValid() || g.Bits() < largest.Bits() {
			largest = g
		}
	}
	out.Free = left.String()
	if largest.IsValid() {
		out.Largest = largest.String()
	}
	// Never show 100% while something is free, or 0% while something is used.
	out.Percent = int(math.Round(100 * (1 - share)))
	if out.Percent == 100 && share > 0 {
		out.Percent = 99
	}
	if out.Percent == 0 && share < 1 {
		out.Percent = 1
	}
	return out
}

// NetDiff is one entry before and after a change. Before is missing for a new
// entry and After for a removed one.
type NetDiff struct {
	Before *Block `json:",omitempty"`
	After  *Block `json:",omitempty"`
}

func (d NetDiff) Block() Block {
	if d.After != nil {
		return *d.After
	}
	return *d.Before
}

// NetEffect is what a change sheet would do.
type NetEffect struct {
	Summary []string
	Rows    []NetDiff
	// Near covers every entry that the decision rests on.
	Near  string
	after Networks
}

// After is the plan once this change is approved.
func (e NetEffect) After() Networks { return e.after }

// Change works out what a sheet does to the plan. held are the networks that
// open requests of other people ask for.
func (n Networks) Change(steps []NetStep, held []Block) (NetEffect, error) {
	if err := checkSearchCount(steps); err != nil {
		return NetEffect{}, err
	}
	out := NetEffect{Summary: []string{}, after: n.clone()}
	count := map[string]int{}
	room := &finder{held: held}
	for _, s := range steps {
		said, err := out.after.step(s, room)
		if err != nil {
			return out, fmt.Errorf("line %d: %w", s.Line, err)
		}
		if said != "" {
			out.Summary = append(out.Summary, said)
			count[s.Action]++
		}
	}
	if len(out.Summary) > shownSteps {
		out.Summary = []string{}
		for _, action := range slices.Sorted(maps.Keys(count)) {
			out.Summary = append(out.Summary, fmt.Sprintf("%d lines with the action %s", count[action], action))
		}
	}
	// A sheet may leave out the kind. Whatever holds other entries is a container.
	for d, list := range out.after.domains {
		for i, e := range list {
			if e.b.Kind == "" {
				list[i].b.Kind = Subnet
				if len(out.after.inside(d, e.p)) > 1 {
					list[i].b.Kind = Container
				}
			}
		}
	}
	if err := out.after.check(); err != nil {
		return out, err
	}
	if err := out.after.twins(); err != nil {
		return out, err
	}
	out.Rows = n.compare(out.after)
	if len(out.Rows) == 0 {
		return out, errors.New("this sheet changes nothing")
	}
	for _, r := range out.Rows {
		if r.Before != nil {
			continue
		}
		for _, h := range held {
			if r.After.collides(h) {
				return out, Hidden{fmt.Sprintf("another open request already asks for %s. Wait until it is decided", h.Label()),
					fmt.Sprintf("another open request already uses addresses of %s. Wait until it is decided", r.After.Prefix)}
			}
		}
	}
	out.Near = n.near(out.Rows)
	return out, nil
}

// collides tells whether two new entries cannot both exist.
func (b Block) collides(o Block) bool {
	if b.Domain != o.Domain {
		return false
	}
	p, q := b.prefix(), o.prefix()
	if p == q {
		return true
	}
	if !p.IsValid() || !q.IsValid() || !p.Overlaps(q) {
		return false
	}
	outer := b
	if q.Bits() < p.Bits() {
		outer = o
	}
	return outer.Kind != Container
}

func (n Networks) compare(after Networks) []NetDiff {
	out := []NetDiff{}
	for _, d := range slices.Compact(slices.Sorted(slices.Values(append(n.names(), after.names()...)))) {
		a, b := n.domains[d], after.domains[d]
		for len(a) > 0 || len(b) > 0 {
			order := 0
			switch {
			case len(a) == 0:
				order = 1
			case len(b) == 0:
				order = -1
			default:
				order = a[0].p.Compare(b[0].p)
			}
			switch {
			case order < 0:
				out = append(out, NetDiff{Before: &a[0].b})
				a = a[1:]
			case order > 0:
				out = append(out, NetDiff{After: &b[0].b})
				b = b[1:]
			default:
				if Fingerprint(a[0].b) != Fingerprint(b[0].b) {
					out = append(out, NetDiff{Before: &a[0].b, After: &b[0].b})
				}
				a, b = a[1:], b[1:]
			}
		}
	}
	return out
}

// near identifies the entries a decision rests on: what a change touches, what
// lies inside it, and who may decide about the containers around it. Edits
// elsewhere leave an open request valid.
func (n Networks) near(rows []NetDiff) string {
	seen := map[string]bool{}
	list := []any{}
	add := func(kind string, b Block, v any) {
		if key := kind + b.Domain + " " + b.Prefix; !seen[key] {
			seen[key] = true
			list = append(list, v)
		}
	}
	for _, r := range rows {
		b := r.Block()
		p := b.prefix()
		for _, up := range n.above(b.Domain, p) {
			add("above ", up, []any{up.Domain, up.Prefix, up.Kind, up.Team, up.Reviewers})
		}
		if r.Before != nil && r.After != nil && r.Before.Kind == r.After.Kind {
			// Take the entry from the plan, not from the request. Someone else may
			// have changed it since.
			live, _ := n.get(b.Domain, p)
			add("in ", b, live)
			continue
		}
		for _, e := range n.inside(b.Domain, p) {
			add("in ", e.b, e.b)
		}
	}
	return Fingerprint(list)
}

// Allows tells whether every touched entry lies inside one that names the
// person. Nobody gets rights over an entry from that entry itself, or from the
// change they ask for.
func (n Networks) Allows(rows []NetDiff, named func(Block) bool) bool {
	for _, r := range rows {
		b := r.Block()
		if !slices.ContainsFunc(n.above(b.Domain, b.prefix()), named) {
			return false
		}
	}
	return len(rows) > 0
}

// Within tells whether an entry, or one that contains it, names the person.
func (n Networks) Within(domain, prefix string, named func(Block) bool) bool {
	p, err := network(prefix)
	if err != nil && prefix != "" {
		return false
	}
	b, ok := n.get(domain, p)
	return ok && named(b) || slices.ContainsFunc(n.above(domain, p), named)
}

// NetView is one entry as shown to a person.
type NetView struct {
	Block
	Depth int
	Space
}

// View lists the entries that named returns true for, with everything inside
// them. Depth counts from the outermost entry shown.
func (n Networks) View(named func(Block) bool) []NetView {
	out := []NetView{}
	for _, d := range n.names() {
		var open []netEntry
		for _, e := range n.domains[d] {
			for len(open) > 0 && open[len(open)-1].p.IsValid() && !open[len(open)-1].p.Overlaps(e.p) {
				open = open[:len(open)-1]
			}
			if len(open) == 0 && !named(e.b) {
				continue
			}
			out = append(out, NetView{e.b, len(open), n.Space(e.b)})
			open = append(open, e)
		}
	}
	return out
}

var vlanQuery = regexp.MustCompile(`^vlan ?([0-9]{1,4})$`)

// NetMatch finds entries by address, prefix, VLAN number or text. An address
// finds every entry that holds it.
func NetMatch(query string) func(Block) bool {
	q := strings.ToLower(strings.TrimSpace(query))
	if p, err := netip.ParsePrefix(q); err == nil {
		return func(b Block) bool { x := b.prefix(); return x.IsValid() && x.Overlaps(p) }
	}
	if ip, err := netip.ParseAddr(q); err == nil {
		return func(b Block) bool { x := b.prefix(); return x.IsValid() && x.Contains(ip) }
	}
	if m := vlanQuery.FindStringSubmatch(q); m != nil {
		return func(b Block) bool { return b.VLAN > 0 && strconv.Itoa(b.VLAN) == strings.TrimLeft(m[1], "0") }
	}
	return func(b Block) bool {
		texts := []string{b.Domain, b.Name, b.Owner, b.Group, b.Kind, b.Note}
		for k, v := range b.Fields {
			texts = append(texts, k+"="+v)
		}
		return slices.ContainsFunc(slices.Concat(texts, b.Team, b.Reviewers), func(s string) bool { return strings.Contains(strings.ToLower(s), q) })
	}
}

// NetChange is one request to change the plan, rebuilt from its events.
type NetChange struct {
	ID, Revision, Reason string
	State                string // proposed, approved or withdrawn
	Requester, Decider   string
	Proposed             time.Time
	Decided              *time.Time `json:",omitempty"`
	Answer               string     // of the person who decided
	Sheet                string     // identifies the sheet, so that a repeated request is no second one
	Summary              []string
	Rows                 []NetDiff
	Notes                []string // what the live services mean for it
	Near                 string
}

// Seal fixes everything that an approver decides about.
func (c NetChange) Seal() string {
	return Fingerprint([]any{c.ID, c.Requester, c.Reason, c.Sheet, c.Summary, c.Rows, c.Notes, c.Near})
}

// Current tells whether the entries that a request rests on are unchanged.
func (c NetChange) Current(n Networks) bool { return n.near(c.Rows) == c.Near }

// With returns the plan after exactly these rows.
func (n Networks) With(rows []NetDiff) (Networks, error) {
	out := n.clone()
	out.apply(rows)
	return out, out.check()
}

func (n Networks) apply(rows []NetDiff) {
	for _, r := range rows {
		if r.After == nil {
			n.drop(*r.Before)
		}
	}
	for _, r := range rows {
		if r.After != nil {
			n.put(*r.After)
		}
	}
}

// Held returns the networks that open requests ask for.
func Held(changes []NetChange, except string) []Block {
	var out []Block
	for _, c := range changes {
		if c.State != "proposed" || c.ID == except {
			continue
		}
		for _, r := range c.Rows {
			if r.Before == nil {
				out = append(out, *r.After)
			}
		}
	}
	return out
}

// NetEvents are the kinds of events that make up a network plan.
var NetEvents = []string{"net-proposed", "net-approved", "net-withdrawn"}

// NetHistory rebuilds the plan and all requests, oldest first. An approval
// carries out exactly the rows that were approved.
func NetHistory(events []WindowEvent) (Networks, []NetChange, error) {
	plan := Networks{map[string][]netEntry{}}
	list := []NetChange{}
	at := map[string]int{}
	for _, e := range events {
		var c NetChange
		if json.Unmarshal(e.Body, &c) != nil || c.ID == "" {
			return plan, nil, errors.New("unreadable network plan")
		}
		i, known := at[c.ID]
		if e.Kind == "net-proposed" {
			if known || c.Seal() != c.Revision {
				return plan, nil, errors.New("a request in the network plan was stored twice or altered")
			}
			c.State, c.Proposed = "proposed", e.Occurred.UTC()
			at[c.ID] = len(list)
			list = append(list, c)
			continue
		}
		if !known || list[i].State != "proposed" || list[i].Revision != c.Revision {
			return plan, nil, errors.New("a decision in the network plan without its request")
		}
		when := e.Occurred.UTC()
		x := &list[i]
		x.Decider, x.Decided, x.Answer, x.State = e.Actor, &when, c.Answer, "withdrawn"
		if e.Kind != "net-approved" {
			continue
		}
		x.State = "approved"
		plan.apply(x.Rows)
	}
	if err := plan.check(); err != nil {
		return plan, nil, fmt.Errorf("the stored network plan breaks its own rules: %w", err)
	}
	return plan, list, nil
}
