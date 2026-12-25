// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxNetSteps limits one change sheet, so that it can be reviewed.
const MaxNetSteps = 5000

// NetStep is one line of a change sheet.
type NetStep struct {
	Line                   int
	Action, Domain, Prefix string
	Length                 int
	// filled holds the other columns that have a value. An empty text clears it.
	filled map[string]string
	// columns are all columns of the sheet.
	columns []string
}

var (
	netActions = []string{"set", "add", "edit", "next", "split", "merge", "remove"}
	netColumns = []string{"action", "domain", "prefix", "length", "kind", "name", "owner", "vlan", "group", "team", "reviewers", "fields", "note"}
)

// oneField starts the title of a column that holds a single custom field.
const oneField = "field."

// ReadNetSheet reads a change sheet as spreadsheets save it. Columns may come in
// any order, and only domain and prefix are required.
func ReadNetSheet(text string) ([]NetStep, error) {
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
		title = strings.TrimSpace(title)
		name, single := strings.CutPrefix(title, oneField)
		if !single {
			title = strings.ToLower(title)
		}
		if !slices.Contains(netColumns, title) && !(single && netField.MatchString(name)) {
			return nil, fmt.Errorf("unknown column %q. The columns are %s. Name a column field.NAME to keep its values as a custom field", title, strings.Join(netColumns, ", "))
		}
		if slices.Contains(head[:i], title) {
			return nil, fmt.Errorf("the column %s is there twice", title)
		}
		head[i] = title
	}
	if !slices.Contains(head, "domain") || !slices.Contains(head, "prefix") {
		return nil, errors.New("the sheet needs the columns domain and prefix")
	}
	var out []NetStep
	for {
		row, err := src.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the sheet cannot be read: %w", err)
		}
		line, _ := src.FieldPos(0)
		if !slices.ContainsFunc(row, func(cell string) bool { return strings.TrimSpace(cell) != "" }) {
			continue // Spreadsheets add empty lines.
		}
		if len(out) == MaxNetSteps {
			return nil, fmt.Errorf("one sheet has up to %d lines", MaxNetSteps)
		}
		s := NetStep{Line: line, Action: "set", filled: map[string]string{}, columns: head}
		for i, cell := range row {
			cell = unquoted(strings.TrimSpace(cell))
			if cell == "" {
				continue
			}
			switch head[i] {
			case "action":
				s.Action = strings.ToLower(cell)
			case "domain":
				s.Domain = cell
			case "prefix":
				s.Prefix = cell
			case "length":
				if s.Length, err = strconv.Atoi(strings.TrimPrefix(cell, "/")); err != nil {
					return nil, fmt.Errorf("line %d: a length is a number such as 26", line)
				}
			default:
				if cell == "-" {
					cell = ""
				}
				s.filled[head[i]] = cell
			}
		}
		if !slices.Contains(netActions, s.Action) {
			return nil, fmt.Errorf("line %d: the action is one of %s", line, strings.Join(netActions, ", "))
		}
		if (s.Length != 0) != (s.Action == "next" || s.Action == "split") {
			return nil, fmt.Errorf("line %d: next and split need a length, and no other action has one", line)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, errors.New("the sheet has no lines")
	}
	return out, nil
}

// formula lists the characters with which a spreadsheet starts a calculation.
const formula = "=+-@\t\r"

// Quoted keeps a spreadsheet from running a text as a formula. unquoted takes
// that mark away again when zonectl reads the file.
func Quoted(s string) string {
	if len(s) > 1 && strings.ContainsRune(formula+"'", rune(s[0])) {
		return "'" + s
	}
	return s
}

func unquoted(s string) string {
	if len(s) > 2 && s[0] == '\'' && strings.ContainsRune(formula+"'", rune(s[1])) {
		return s[1:]
	}
	return s
}

func listed(s string) []string {
	var out []string
	for _, part := range strings.Split(s, "|") {
		if part = strings.TrimSpace(part); part != "" && !slices.Contains(out, part) {
			out = append(out, part)
		}
	}
	return out
}

// kept returns what a set line leaves of an entry: the values of all columns
// that the sheet does not have. A list without a column for the team must not
// take a container away from its team.
func (s NetStep) kept(old Block) Block {
	has := func(title string) bool { return slices.Contains(s.columns, title) }
	b := Block{Domain: old.Domain, Prefix: old.Prefix}
	if s.filled["kind"] == "" {
		b.Kind = old.Kind
	}
	if !has("name") {
		b.Name = old.Name
	}
	if !has("owner") {
		b.Owner = old.Owner
	}
	if !has("note") {
		b.Note = old.Note
	}
	if !has("team") {
		b.Team = old.Team
	}
	if !has("reviewers") {
		b.Reviewers = old.Reviewers
	}
	if !has("vlan") {
		b.VLAN = old.VLAN
	}
	if !has("group") && (!has("vlan") || s.filled["vlan"] != "") {
		b.Group = old.Group
	}
	if !has("fields") {
		b.Fields = maps.Clone(old.Fields)
		for _, title := range s.columns {
			if name, ok := strings.CutPrefix(title, oneField); ok {
				delete(b.Fields, name)
			}
		}
	}
	return b
}

// fill puts the values of one line into an entry.
func (s NetStep) fill(b *Block) error {
	b.Fields = maps.Clone(b.Fields)
	if all, ok := s.filled["fields"]; ok {
		b.Fields = nil
		for _, part := range listed(all) {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				return errors.New("write custom fields as name=value | name=value")
			}
			b.field(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	for title, v := range s.filled {
		switch title {
		case "kind":
			b.Kind = strings.ToLower(v)
		case "name":
			b.Name = v
		case "owner":
			b.Owner = v
		case "group":
			b.Group = v
		case "note":
			b.Note = v
		case "team":
			b.Team = listed(v)
		case "reviewers":
			b.Reviewers = listed(v)
		case "vlan":
			if v == "" {
				b.VLAN, b.Group = 0, s.filled["group"]
				continue
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return errors.New("a VLAN is a number from 1 to 4094")
			}
			b.VLAN = n
		default:
			if name, ok := strings.CutPrefix(title, oneField); ok {
				b.field(name, v)
			}
		}
	}
	if len(b.Fields) == 0 {
		b.Fields = nil
	}
	return nil
}

func (b *Block) field(name, value string) {
	if value == "" {
		delete(b.Fields, name)
		return
	}
	if b.Fields == nil {
		b.Fields = map[string]string{}
	}
	b.Fields[name] = value
}

// step changes the plan by one line of a sheet and says what it did.
func (n Networks) step(s NetStep, room *finder) (string, error) {
	if s.Action != "next" {
		room.free = nil // This line may take or give space.
	}
	var p netip.Prefix
	if s.Prefix != "" {
		var err error
		if p, err = network(s.Prefix); err != nil {
			return "", fmt.Errorf("%s: %w", s.Prefix, err)
		}
		s.Prefix = p.String()
	}
	old, known := n.get(s.Domain, p)
	b := Block{Domain: s.Domain, Prefix: s.Prefix}
	if !known && slices.Contains([]string{"edit", "next", "split", "remove"}, s.Action) {
		return "", errors.New(b.Label() + " is not in the plan")
	}
	switch s.Action {
	case "add", "set":
		if known && s.Action == "add" {
			return "", errors.New(b.Label() + " is already in the plan. Edit it instead")
		}
		if known {
			b = s.kept(old)
		}
		if err := s.fill(&b); err != nil {
			return "", err
		}
		if b.Kind == "" && !p.IsValid() {
			b.Kind = RoutingDomain
		}
		n.put(b)
		switch {
		case !known:
			return "Add " + b.Label(), nil
		case Fingerprint(b) == Fingerprint(old):
			return "", nil
		}
		return "Set the details of " + b.Label(), nil
	case "edit":
		b = old
		if err := s.fill(&b); err != nil {
			return "", err
		}
		n.put(b)
		return "Edit " + b.Label(), nil
	case "remove":
		if more := len(n.inside(s.Domain, p)) - 1; more > 0 {
			return "", fmt.Errorf("%s still holds %d other entries. Remove them first", old.Label(), more)
		}
		n.drop(old)
		return "Remove " + old.Label(), nil
	case "next":
		if old.Kind != Container {
			return "", errors.New(old.Label() + " is not a container")
		}
		if s.Length <= p.Bits() || s.Length > p.Addr().BitLen() {
			return "", fmt.Errorf("the length must be greater than %d", p.Bits())
		}
		found, err := room.next(n, s.Domain, p, s.Length)
		if err != nil {
			return "", err
		}
		if !found.IsValid() {
			return "", fmt.Errorf("%s has no free /%d", old.Label(), s.Length)
		}
		b.Prefix = found.String()
		if err := s.fill(&b); err != nil {
			return "", err
		}
		n.put(b)
		return fmt.Sprintf("Take the next free /%d of %s, which is %s", s.Length, old.Label(), b.Prefix), nil
	case "split":
		return n.split(s, p, old)
	}
	return n.merge(s, p, b, known)
}

func (n Networks) split(s NetStep, p netip.Prefix, old Block) (string, error) {
	if !p.IsValid() {
		return "", errors.New("only an entry with a prefix can be split")
	}
	more := s.Length - p.Bits()
	if more < 1 || s.Length > p.Addr().BitLen() || 1<<min(more, 30) > maxParts {
		return "", fmt.Errorf("split %s into 2 to %d parts, so use a length from %d to %d", s.Prefix, maxParts, p.Bits()+1, min(p.Bits()+8, p.Addr().BitLen()))
	}
	for _, e := range n.direct(s.Domain, p) {
		if e.p.Bits() < s.Length {
			return "", fmt.Errorf("%s inside it is larger than a /%d", e.b.Prefix, s.Length)
		}
	}
	n.drop(old)
	size := power(p.Addr().BitLen() - s.Length)
	for i := range 1 << more {
		q := netip.PrefixFrom(at(p, new(big.Int).Mul(size, big.NewInt(int64(i)))), s.Length)
		if _, ok := n.get(s.Domain, q); ok {
			continue // An entry of exactly this size is there already.
		}
		b := old
		b.Prefix = q.String()
		if err := s.fill(&b); err != nil {
			return "", err
		}
		if b.Name != "" {
			b.Name += " " + strconv.Itoa(i+1)
		}
		n.put(b)
	}
	return fmt.Sprintf("Split %s into %d parts of /%d", old.Label(), 1<<more, s.Length), nil
}

func (n Networks) merge(s NetStep, p netip.Prefix, b Block, known bool) (string, error) {
	if known || !p.IsValid() {
		return "", errors.New("give the prefix of the merged network. It must not be in the plan yet")
	}
	parts := n.direct(s.Domain, p)
	if len(parts) < 2 {
		return "", errors.New("the plan has no two entries inside " + b.Label())
	}
	if left := n.free(s.Domain, p, nil); len(left) > 0 {
		return "", fmt.Errorf("%s is not in the plan, so its parts do not fill %s", left[0], b.Label())
	}
	first := parts[0].b
	differ := func(f func(Block) any) bool {
		return slices.ContainsFunc(parts, func(e *netEntry) bool { return Fingerprint(f(e.b)) != Fingerprint(f(first)) })
	}
	given := func(title string) bool { _, ok := s.filled[title]; return ok }
	switch {
	case differ(func(b Block) any { return b.Kind }):
		return "", errors.New("its parts are of different kinds")
	case differ(func(b Block) any { return []any{b.VLAN, b.Group} }) && !given("vlan"):
		return "", errors.New("its parts are on different VLANs. Give the VLAN of the merged network, or - for none")
	case differ(func(b Block) any { return []any{b.Team, b.Reviewers} }) && !(given("team") && given("reviewers")):
		return "", errors.New("its parts belong to different teams. Give the team and the reviewers, or - for none")
	}
	said := fmt.Sprintf("Merge %d entries into %s", len(parts), b.Label())
	if differ(func(b Block) any { return []any{b.Name, b.Owner, b.Note, b.Fields} }) {
		said += ", which takes the name, owner, note and fields of " + first.Prefix + " unless the sheet gives others"
	}
	// Dropping moves the entries that parts points to, so copy them first.
	old := []Block{}
	for _, e := range parts {
		old = append(old, e.b)
	}
	for _, e := range old {
		n.drop(e)
	}
	first.Prefix = b.Prefix
	if err := s.fill(&first); err != nil {
		return "", err
	}
	n.put(first)
	return said, nil
}

// NetSheet writes entries as a change sheet. Reading it back sets exactly the
// same entries.
func NetSheet(blocks []Block) [][]string {
	out := [][]string{slices.DeleteFunc(slices.Clone(netColumns), func(c string) bool { return c == "length" })}
	for _, b := range blocks {
		vlan, fields := "", []string{}
		if b.VLAN > 0 {
			vlan = strconv.Itoa(b.VLAN)
		}
		for _, k := range slices.Sorted(maps.Keys(b.Fields)) {
			fields = append(fields, k+"="+b.Fields[k])
		}
		row := []string{"set", b.Domain, b.Prefix, b.Kind, b.Name, b.Owner, vlan, b.Group, strings.Join(b.Team, " | "), strings.Join(b.Reviewers, " | "), strings.Join(fields, " | "), b.Note}
		for i := range row {
			row[i] = Quoted(row[i])
		}
		out = append(out, row)
	}
	return out
}
