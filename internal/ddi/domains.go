// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

const MaxDomains = 50

// Registration is what the responsible team recorded about one registered
// domain. zonectl reports on it and never renews, pays for or transfers it.
type Registration struct {
	Name, Registrar, Owner string
	Expires                string // a date
	Renewal                string // automatic, manual or ending
	Nameservers            []string
}

// ParentView is what one server of the parent zone says about a domain.
type ParentView struct {
	Server, Problem string
	Delegated       bool
	Nameservers     []string
	Glue            map[string][]string
	DS              []string
	DSTTL           uint32 // how long caches keep them
}

// ServerView is what one of the domain's own servers says.
type ServerView struct {
	Server, Problem string
	Serial          uint32
	Nameservers     []string
	Addresses       map[string][]string
	Keys            int
	Matched         []string   // DS values at the parent that belong to a published key
	Linked          []string   // matched values whose key also signs the key set now
	SignedUntil     *time.Time `json:",omitempty"`
	// Every published key, the ones that sign the key set and the ones that sign
	// the zone, each named by its DS value.
	Published, Signing, Data []string
	KeyTTL                   uint32
	Wanted                   []string // the DS values that the zone asks its parent for, RFC 7344
}

// RegistryView is the public registry record of a domain, read over RDAP.
type RegistryView struct {
	Source      Source
	Registrar   string
	Expires     string
	Nameservers []string
	Status      []string
}

// DomainCheck is one live look at a domain from every configured server.
type DomainCheck struct {
	Name     string
	Source   Source
	Parents  []ParentView
	Servers  []ServerView
	Registry *RegistryView `json:",omitempty"`
	// Validation is what a validating resolver finds: secure, insecure or bogus.
	// It is empty if none is configured or it gave no usable answer.
	Validation string `json:",omitempty"`
}

// Complete reports whether every configured source answered. Only then can a
// missing problem count as fixed.
func (c DomainCheck) Complete() bool {
	bad := len(c.Parents) == 0 || len(c.Servers) == 0 || c.Registry != nil && c.Registry.Source.Problem != ""
	for _, p := range c.Parents {
		bad = bad || p.Problem != ""
	}
	for _, s := range c.Servers {
		bad = bad || s.Problem != ""
	}
	return !bad
}

// DomainAlert is one problem with a domain. It stays open until a complete
// check no longer shows it.
type DomainAlert struct {
	ID, Domain, Owner      string
	Level, Problem, Action string
	State                  string // open or fixed
	Since                  time.Time
	Fixed                  *time.Time `json:",omitempty"`
}

// Registrations reads the domain register.
func Registrations(r io.Reader) ([]Registration, error) {
	src := csv.NewReader(r)
	header, err := src.Read()
	if err != nil || !slices.Equal(header, []string{"domain", "registrar", "owner", "expires", "renewal", "nameservers"}) {
		return nil, errors.New("expected header domain,registrar,owner,expires,renewal,nameservers")
	}
	out := []Registration{}
	seen := map[string]bool{}
	for line := 2; ; line++ {
		f, err := src.Read()
		if err == io.EOF {
			return out, nil
		}
		bad := func(why string) ([]Registration, error) { return nil, fmt.Errorf("CSV record %d %s", line, why) }
		if err != nil {
			return bad("is malformed")
		}
		name, err := Host(f[0])
		if err != nil || !strings.Contains(strings.TrimSuffix(name, "."), ".") {
			return bad("needs a registered domain such as example.com")
		}
		if seen[name] {
			return bad("repeats a domain")
		}
		seen[name] = true
		d := Registration{Name: name, Registrar: strings.TrimSpace(unquoted(f[1])), Owner: strings.TrimSpace(unquoted(f[2])), Expires: f[3], Renewal: f[4]}
		if d.Registrar == "" || d.Owner == "" || len(d.Registrar) > 200 || len(d.Owner) > 200 {
			return bad("needs a registrar and an owner of up to 200 bytes")
		}
		if _, err = time.Parse(time.DateOnly, d.Expires); err != nil {
			return bad("needs an expiry date such as 2027-01-31")
		}
		if !slices.Contains([]string{"automatic", "manual", "ending"}, d.Renewal) {
			return bad("needs renewal automatic, manual or ending")
		}
		for _, n := range strings.Fields(f[5]) {
			host, err := Host(n)
			if err != nil {
				return bad("has an invalid nameserver")
			}
			d.Nameservers = append(d.Nameservers, host)
		}
		slices.Sort(d.Nameservers)
		d.Nameservers = slices.Compact(d.Nameservers)
		if len(d.Nameservers) == 0 || len(d.Nameservers) > 13 {
			return bad("needs 1 to 13 nameservers separated by spaces")
		}
		if out = append(out, d); len(out) > MaxDomains {
			return nil, fmt.Errorf("one site can track up to %d domains", MaxDomains)
		}
	}
}

// DomainSheet writes a register in the form that Registrations reads.
func DomainSheet(list []Registration) [][]string {
	rows := [][]string{{"domain", "registrar", "owner", "expires", "renewal", "nameservers"}}
	for _, d := range list {
		rows = append(rows, []string{d.Name, Quoted(d.Registrar), Quoted(d.Owner), d.Expires, d.Renewal, strings.Join(d.Nameservers, " ")})
	}
	return rows
}

func differs(have, want []string) string {
	var missing, extra []string
	for _, n := range want {
		if !slices.Contains(have, n) {
			missing = append(missing, n)
		}
	}
	for _, n := range have {
		if !slices.Contains(want, n) {
			extra = append(extra, n)
		}
	}
	var out []string
	if len(missing) > 0 {
		out = append(out, "missing "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		out = append(out, "unexpected "+strings.Join(extra, ", "))
	}
	return strings.Join(out, " and ")
}

// holds are registry states in which a domain stops working or is about to.
var holds = []string{"client hold", "server hold", "pending delete", "redemption period", "inactive"}

// ProblemsWith compares the register, the parent and the domain's own servers.
// Either argument may be nil.
func ProblemsWith(d *Registration, c *DomainCheck, now time.Time) []DomainAlert {
	var out []DomainAlert
	name, owner, registrar := "", "Nobody recorded", "the registrar"
	if c != nil {
		name = c.Name
	}
	if d != nil {
		name, owner, registrar = d.Name, d.Owner, d.Registrar
	}
	add := func(kind, level, problem, action string) {
		out = append(out, DomainAlert{ID: Fingerprint([]string{name, kind})[:16], Domain: name, Owner: owner, Level: level, Problem: problem, Action: action, State: "open"})
	}
	if d == nil {
		add("unrecorded", "warning", "Nobody is recorded as responsible for this domain.", "Add it to the domain register with its owner and expiry date.")
	}
	expires, from, renewal := "", "register", "manual"
	if d != nil {
		expires, renewal = d.Expires, d.Renewal
	}
	if c != nil && c.Registry != nil {
		r := c.Registry
		if r.Source.Problem != "" {
			add("registry", "notice", "The registry record could not be read. "+r.Source.Problem, "Check the RDAP address and the network path.")
		} else {
			if r.Expires != "" {
				if d != nil && d.Expires != r.Expires {
					add("expiry-differs", "warning", "The register says it expires on "+d.Expires+". The registry says "+r.Expires+".", "Correct the register if the registry is right.")
				}
				expires, from = r.Expires, "registry"
			}
			var bad []string
			for _, s := range r.Status {
				if slices.Contains(holds, strings.ToLower(s)) {
					bad = append(bad, s)
				}
			}
			if len(bad) > 0 {
				add("status "+strings.Join(bad, " "), "urgent", "The registry reports "+strings.Join(bad, ", ")+". The domain does not work or will soon stop.", "Contact "+registrar+" now.")
			}
		}
	}
	if end, err := time.Parse(time.DateOnly, expires); err == nil {
		days := int(end.Sub(now.UTC().Truncate(24*time.Hour)) / (24 * time.Hour))
		renew := "Renew it yourself at " + registrar + ". zonectl never renews or pays."
		when := fmt.Sprintf("It expires on %s, in %d days, according to the %s.", expires, days, from)
		switch {
		case days < 0 && renewal == "ending":
			add("expiry", "notice", "It ended on "+expires+" as planned.", "Remove its delegation checks and register entry when nothing uses it.")
		case days < 0:
			add("expiry", "urgent", "It expired on "+expires+" according to the "+from+".", renew)
		case renewal == "ending" && days <= 30:
			add("expiry", "notice", when+" It will not be renewed.", "Confirm that nothing still uses it.")
		case renewal == "manual" && days <= 14:
			add("expiry", "urgent", when, renew)
		case renewal == "manual" && days <= 60:
			add("expiry", "warning", when, renew)
		case renewal == "automatic" && days <= 3:
			add("expiry", "urgent", when+" The automatic renewal has not happened.", renew)
		case renewal == "automatic" && days <= 14:
			add("expiry", "warning", when+" The automatic renewal has not happened.", "Check the payment method at "+registrar+".")
		}
	}
	if c == nil {
		return out
	}
	var parent *ParentView
	for i, p := range c.Parents {
		if p.Problem != "" {
			add("parent "+p.Server, "warning", "Parent server "+p.Server+" could not be read. "+p.Problem, "Check the path to this server. Its view of the delegation is unknown.")
			continue
		}
		if parent == nil {
			parent = &c.Parents[i]
			continue
		}
		if p.Delegated != parent.Delegated || !slices.Equal(p.Nameservers, parent.Nameservers) || !slices.Equal(p.DS, parent.DS) || !maps.EqualFunc(p.Glue, parent.Glue, slices.Equal) {
			add("parents-differ", "warning", "Parent servers "+parent.Server+" and "+p.Server+" give different delegations.", "Wait for the parent zone to transfer, then check again.")
		}
	}
	var child *ServerView
	for i, s := range c.Servers {
		if s.Problem != "" {
			add("server "+s.Server, "urgent", "Nameserver "+s.Server+" does not serve this domain. "+s.Problem, "Repair the server, or remove it from the delegation.")
			continue
		}
		if child == nil {
			child = &c.Servers[i]
			continue
		}
		if s.Serial != child.Serial {
			add("serial", "warning", fmt.Sprintf("Nameservers serve different versions, %d on %s and %d on %s.", child.Serial, child.Server, s.Serial, s.Server), "Wait for the zone transfer, then check it if the difference stays.")
		}
		if !slices.Equal(s.Nameservers, child.Nameservers) {
			add("servers-differ", "warning", "Nameservers "+child.Server+" and "+s.Server+" publish different NS records.", "Check the zone transfer between them.")
		}
	}
	if parent != nil && !parent.Delegated {
		add("undelegated", "urgent", "The parent does not delegate this domain.", "Add its nameservers at "+registrar+".")
		return out
	}
	if parent != nil && d != nil {
		if diff := differs(parent.Nameservers, d.Nameservers); diff != "" {
			add("recorded "+diff, "warning", "The delegation at the parent differs from the register: "+diff+".", "Find out who changed the delegation. Correct the register or the parent.")
		}
	}
	if c.Validation == Bogus {
		add("bogus", "urgent", "A validating resolver refuses this domain. Everyone who uses such a resolver cannot reach it.", "Compare the DS record at the parent with the keys and signatures of the zone. Caches can keep a refusal for a while after a repair.")
	}
	if parent == nil || child == nil {
		return out
	}
	if diff := differs(parent.Nameservers, child.Nameservers); diff != "" {
		add("nameservers "+diff, "warning", "The delegation at the parent differs from the NS records in the zone: "+diff+".", "Make the NS records in the zone and at "+registrar+" the same.")
	}
	for _, n := range parent.Nameservers {
		if n != name && !strings.HasSuffix(n, "."+name) {
			continue
		}
		glue, own := parent.Glue[n], child.Addresses[n]
		if len(glue) == 0 {
			add("glue "+n, "urgent", "The parent has no address for "+n+", which is inside this domain. Resolvers cannot find it.", "Add a glue address at "+registrar+".")
		} else if slices.ContainsFunc(glue, func(ip string) bool { return !slices.Contains(own, ip) }) {
			add("glue "+n, "urgent", "The parent sends resolvers for "+n+" to "+strings.Join(glue, ", ")+". The zone says "+cmp.Or(strings.Join(own, ", "), "nothing")+".", "Correct the glue address at "+registrar+" or the record in the zone.")
		} else if len(glue) < len(own) {
			add("glue "+n, "notice", "The parent knows only "+strings.Join(glue, ", ")+" for "+n+". The zone says "+strings.Join(own, ", ")+".", "Add the other addresses at "+registrar+".")
		}
	}
	switch {
	case len(parent.DS) == 0:
		if child.Keys > 0 {
			add("dnssec", "notice", "The zone is signed, but the parent has no DS record. Resolvers do not validate it.", "Publish the DS record at "+registrar+" when the signing keys are settled.")
		}
	case len(child.Matched) == 0:
		add("dnssec", "urgent", "No published key matches the DS record at the parent. Validating resolvers refuse every answer.", "Restore the matching key, or correct the DS record at "+registrar+".")
	case len(child.Linked) == 0:
		add("dnssec", "urgent", "The key signature of the zone is missing, invalid or expired. Validating resolvers refuse every answer.", "Sign the zone again and check the clock of the signer.")
	default:
		if child.SignedUntil != nil && child.SignedUntil.Sub(now) < 3*24*time.Hour {
			add("signature", "warning", "The key signature ends at "+child.SignedUntil.UTC().Format(time.RFC3339)+".", "Check that the signer still renews signatures.")
		}
		if extra := len(parent.DS) - len(child.Matched); extra > 0 {
			add("old-ds", "notice", fmt.Sprintf("%d DS records at the parent match no published key.", extra), "Expected during a key change. Otherwise remove them at "+registrar+".")
		}
	}
	return out
}

// DomainAlerts replays stored alerts. The newest event of each problem wins.
func DomainAlerts(events []WindowEvent) ([]DomainAlert, error) {
	byID := map[string]DomainAlert{}
	for _, e := range events {
		var a DomainAlert
		if err := json.Unmarshal(e.Body, &a); err != nil || a.ID == "" || a.State != "open" && a.State != "fixed" {
			return nil, errors.New("unreadable domain alert")
		}
		at := e.Occurred.UTC()
		old, known := byID[a.ID]
		a.Since = at
		if known && old.State == "open" {
			a.Since = old.Since
		}
		if a.State == "fixed" {
			a.Fixed = &at
		}
		byID[a.ID] = a
	}
	out := slices.Collect(maps.Values(byID))
	level := map[string]int{"urgent": 0, "warning": 1, "notice": 2}
	slices.SortFunc(out, func(a, b DomainAlert) int {
		return cmp.Or(cmp.Compare(a.State, b.State)*-1, cmp.Compare(level[a.Level], level[b.Level]), cmp.Compare(a.Domain, b.Domain), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// AlertChanges returns the alerts to store after a check. A problem is stored
// once when it appears and again when it becomes more or less serious. It is
// fixed only if the check of its domain was complete, or nothing about the
// domain is configured any more.
func AlertChanges(stored []DomainAlert, register []Registration, checks []DomainCheck, now time.Time) []DomainAlert {
	var found, out []DomainAlert
	complete := map[string]bool{}
	names := map[string]bool{}
	for _, d := range register {
		names[d.Name] = true
	}
	for _, c := range checks {
		names[c.Name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		var d *Registration
		var c *DomainCheck
		if i := slices.IndexFunc(register, func(x Registration) bool { return x.Name == name }); i >= 0 {
			d = &register[i]
		}
		if i := slices.IndexFunc(checks, func(x DomainCheck) bool { return x.Name == name }); i >= 0 {
			c = &checks[i]
		}
		complete[name] = c == nil || c.Complete()
		found = append(found, ProblemsWith(d, c, now)...)
	}
	open := map[string]DomainAlert{}
	for _, a := range stored {
		if a.State == "open" {
			open[a.ID] = a
		}
	}
	for _, a := range found {
		if old, ok := open[a.ID]; !ok || old.Level != a.Level || old.Owner != a.Owner {
			out = append(out, a)
		}
		delete(open, a.ID)
	}
	for _, id := range slices.Sorted(maps.Keys(open)) {
		a := open[id]
		if done, tracked := complete[a.Domain]; tracked && !done {
			continue
		}
		a.State, a.Fixed = "fixed", nil
		out = append(out, a)
	}
	return out
}
