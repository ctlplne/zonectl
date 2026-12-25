// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// A resolver can follow a response policy zone: rules about names of others,
// such as sites that steal passwords. It can also be told who may ask it. Both
// change like any other record set, under the types POLICY and ACCESS.

const (
	PolicyType = "POLICY"
	AccessType = "ACCESS"
	// AccessName is the one set of type ACCESS. It is no DNS name.
	AccessName = "resolver."
)

// rules are the actions that every resolver with response policies knows.
var policyTargets = map[string]string{"block": ".", "empty": "*.", "allow": "rpz-passthru.", "drop": "rpz-drop.", "tcp": "rpz-tcp-only."}

var policyMeaning = map[string]string{
	"block": "clients learn that the name does not exist", "empty": "clients get an empty answer", "allow": "clients get the real answer",
	"drop": "clients get no answer at all", "tcp": "clients must ask again over TCP",
}

// PolicyMeans puts the values of a rule into words.
func PolicyMeans(values []string) string {
	if len(values) == 1 && policyMeaning[values[0]] != "" {
		return policyMeaning[values[0]]
	}
	var to []string
	for _, v := range values {
		to = append(to, strings.TrimPrefix(v, "redirect "))
	}
	return "clients are sent to " + strings.Join(to, ", ")
}

// Trigger is the name that a rule is about.
func Trigger(zone, name string) string { return strings.TrimSuffix(name, zone) }

// special marks rules about addresses, clients or name servers.
func special(trigger string) bool {
	parts := labels(strings.TrimSuffix(trigger, "."))
	return strings.HasPrefix(parts[len(parts)-1], "rpz-")
}

// PolicyRules turns the records of a policy zone into one rule for each name.
func PolicyRules(zone string, records []Record) []Record {
	byName := map[string][]Record{}
	var order []string
	var out []Record
	for _, r := range records {
		if r.Name == zone {
			out = append(out, r) // SOA and NS of the zone itself
			continue
		}
		if byName[r.Name] == nil {
			order = append(order, r.Name)
		}
		byName[r.Name] = append(byName[r.Name], r)
	}
	for _, name := range order {
		list := byName[name]
		rule := Record{Zone: zone, Name: name, Type: PolicyType, TTL: list[0].TTL}
		if special(Trigger(zone, name)) {
			rule.Policy = "a rule about addresses, clients or name servers"
		}
		for _, r := range list {
			rule.HasComments = rule.HasComments || r.HasComments
			rule.Disabled = append(rule.Disabled, r.Disabled...)
			if r.TTL != rule.TTL {
				rule.Policy = cmp.Or(rule.Policy, "a rule with several lifetimes")
			}
			for _, v := range r.Values {
				switch r.Type {
				case "A", "AAAA":
					rule.Values = append(rule.Values, "redirect "+v)
				case "CNAME":
					to := "redirect " + CanonicalName(v)
					for action, target := range policyTargets {
						if v == target {
							to = action
						}
					}
					rule.Values = append(rule.Values, to)
				default:
					rule.Values = append(rule.Values, r.Type+" "+v)
					rule.Policy = cmp.Or(rule.Policy, "own "+r.Type+" data")
				}
			}
		}
		slices.Sort(rule.Values)
		out = append(out, rule)
	}
	return out
}

// PolicyRecords writes a changed rule as the records of the policy zone.
func PolicyRecords(c SetChange) []SetChange {
	sets := func(s *SetState) map[string]*SetState {
		out := map[string]*SetState{}
		if s == nil {
			return out
		}
		for _, v := range s.Values {
			typ, value := "CNAME", policyTargets[v]
			if to, ok := strings.CutPrefix(v, "redirect "); ok {
				value = to
				if ip, err := netip.ParseAddr(to); err == nil {
					typ = "AAAA"
					if ip.Is4() {
						typ = "A"
					}
				}
			}
			if out[typ] == nil {
				out[typ] = &SetState{TTL: s.TTL}
			}
			out[typ].Values = append(out[typ].Values, value)
			slices.Sort(out[typ].Values)
		}
		return out
	}
	before, after := sets(c.Before), sets(c.After)
	var gone, there []SetChange
	for _, typ := range []string{"CNAME", "A", "AAAA"} {
		x := SetChange{Zone: c.Zone, Name: c.Name, Type: typ, Before: before[typ], After: after[typ]}
		switch {
		case x.Before == nil && x.After == nil, x.Before != nil && x.After != nil && x.Before.TTL == x.After.TTL && slices.Equal(x.Before.Values, x.After.Values):
		case x.After == nil:
			gone = append(gone, x)
		default:
			there = append(there, x)
		}
	}
	return append(gone, there...)
}

// policyValue reads one value of a rule.
func policyValue(value string) (string, error) {
	action, to, _ := strings.Cut(strings.Join(strings.Fields(value), " "), " ")
	action = strings.ToLower(action)
	switch {
	case policyTargets[action] != "" && to == "":
		return action, nil
	case action == "redirect" && to != "":
		if ip, err := netip.ParseAddr(to); err == nil {
			if ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
				return "", fmt.Errorf("%q is not an address for clients", to)
			}
			return "redirect " + ip.String(), nil
		}
		name, err := target(to)
		if err != nil || name == "." {
			return "", cmp.Or(err, errors.New("a target is missing"))
		}
		return "redirect " + name, nil
	}
	return "", errors.New("a rule is block, empty, allow, drop, tcp, or redirect with an address or a full name")
}

func accessValue(value string) (string, error) {
	p, err := netip.ParsePrefix(value)
	if err != nil {
		ip, e := netip.ParseAddr(value)
		if e != nil || ip.Zone() != "" {
			return "", fmt.Errorf("%q is not a network such as 192.0.2.0/24", value)
		}
		p = netip.PrefixFrom(ip, ip.BitLen())
	}
	if p != p.Masked() || p.Addr().Is4In6() {
		return "", fmt.Errorf("write the first address of the network instead of %q", value)
	}
	return p.String(), nil
}

// RuleFor returns the rule that decides about a name: its own, or else the
// closest wildcard above it.
func RuleFor(zone string, rules []Record, name string) (Record, bool) {
	at := func(trigger string) (Record, bool) {
		i := slices.IndexFunc(rules, func(r Record) bool { return r.Type == PolicyType && r.Name == trigger+zone })
		if i < 0 {
			return Record{}, false
		}
		return rules[i], true
	}
	if r, ok := at(name); ok {
		return r, true
	}
	for parts := labels(strings.TrimSuffix(name, ".")); len(parts) > 1; {
		parts = parts[1:]
		if r, ok := at("*." + strings.Join(parts, ".") + "."); ok {
			return r, true
		}
	}
	return Record{}, false
}

// Obeys tells whether an answer is what these values of a rule lead to.
func Obeys(values []string, status string, answers []string) bool {
	switch values[0] {
	case "block":
		return status == "NXDOMAIN"
	case "empty":
		return status == "NOERROR" && len(answers) == 0
	}
	return slices.ContainsFunc(answers, func(a string) bool { return slices.Contains(values, "redirect "+a) })
}

func (z zoneSets) rules() []Record {
	var out []Record
	for _, sets := range z {
		if x := sets[PolicyType]; x != nil {
			out = append(out, *x)
		}
	}
	return out
}

// Decide returns for each changed rule what decides about its name before and
// after the change: the rule itself or a wider one. A missing side means that
// clients get the real answer. published tells whether the zones already have
// the change.
func (r RecordRules) Decide(changes []SetChange, published bool) []SetChange {
	was, is := r.sets(), r.after(changes)
	if published {
		was, is = r.after(Reverse(changes)), r.sets()
	}
	before, after := was.rules(), is.rules()
	out := slices.Clone(changes)
	for i, c := range out {
		if c.Type != PolicyType {
			continue
		}
		name := strings.Replace(Trigger(c.Zone, c.Name), "*.", AnyLabel, 1)
		decides := func(rules []Record) *SetState {
			if x, ok := RuleFor(c.Zone, rules, name); ok && !slices.Equal(x.Values, []string{"allow"}) {
				return &SetState{x.TTL, x.Values}
			}
			return nil
		}
		out[i].Before, out[i].After = decides(before), decides(after)
	}
	return out
}

// AnyLabel stands for any name below a wildcard when a server is asked.
const AnyLabel = "zonectl-any."

// checkPolicy refuses a rule that would hide this site's own names, and tells
// how far the rule reaches.
func (r RecordRules) checkPolicy(c SetChange, after []Record, note func(string, ...any)) error {
	name := Trigger(c.Zone, c.Name)
	base, wide := strings.CutPrefix(name, "*.")
	readable := Readable(strings.TrimSuffix(name, "."))
	rule := ""
	if c.After != nil {
		rule = strings.Join(c.After.Values, ", ")
		if len(c.After.Values) > 1 && slices.ContainsFunc(c.After.Values, func(v string) bool {
			_, err := netip.ParseAddr(strings.TrimPrefix(v, "redirect "))
			return err != nil
		}) {
			return errors.New(readable + " can have several values only if all of them are addresses to redirect to")
		}
	}
	if special(name) {
		return errors.New("rules about addresses, clients or name servers change at the DNS provider")
	}
	for _, own := range []string{r.Scope.Zone, r.Scope.Reverse} {
		if rule != "" && rule != "allow" && (dns.IsSubDomain(own, base) || wide && dns.IsSubDomain(base, own)) {
			return errors.New("this rule would hide names of your own zone " + own + ". Change the records there instead")
		}
	}
	if c.Before != nil {
		note("Until now, for %s %s.", readable, PolicyMeans(c.Before.Values))
	}
	if c.After == nil {
		if next, ok := RuleFor(c.Zone, after, strings.Replace(name, "*.", AnyLabel, 1)); ok {
			note("The rule for %s then decides about %s: %s.", Readable(strings.TrimSuffix(Trigger(c.Zone, next.Name), ".")), readable, PolicyMeans(next.Values))
		} else {
			note("No rule covers %s any more, so clients get the real answer.", readable)
		}
		return nil
	}
	note("For %s, %s.", readable, PolicyMeans(c.After.Values))
	other := func(trigger string) bool {
		return slices.ContainsFunc(after, func(x Record) bool { return x.Type == PolicyType && x.Name == trigger+c.Zone })
	}
	switch {
	case wide && !other(base):
		note("The rule does not cover %s itself.", Readable(strings.TrimSuffix(base, ".")))
	case !wide && !other("*."+name):
		note("Names below %s are not covered. Add *.%s for them.", readable, readable)
	}
	if wide {
		if len(labels(strings.TrimSuffix(base, "."))) == 1 {
			note("This covers every name below %s.", base)
		}
		var closer []string
		for _, x := range after {
			if t := Trigger(c.Zone, x.Name); x.Type == PolicyType && x.Name != c.Name && t != base && dns.IsSubDomain(base, strings.TrimPrefix(t, "*.")) && !slices.Equal(x.Values, c.After.Values) {
				closer = append(closer, Readable(strings.TrimSuffix(t, "."))+" ("+strings.Join(x.Values, ", ")+")")
			}
		}
		if len(closer) > 0 {
			note("Closer rules win and stay: %s.", some5(closer))
		}
	}
	return nil
}

// Refresh is how long a resolver may work with an older policy zone.
func (r RecordRules) Refresh() time.Duration {
	for _, x := range r.Records {
		if x.Type == "SOA" && x.Name == r.Policy && len(x.Values) == 1 {
			if f := strings.Fields(x.Values[0]); len(f) == 7 {
				if n, err := strconv.ParseUint(f[3], 10, 32); err == nil {
					return time.Duration(n) * time.Second
				}
			}
		}
	}
	return 0
}

func accessNet(value string) netip.Prefix {
	p, _ := netip.ParsePrefix(value)
	return p
}

// checkAccess keeps the resolver closed to strangers and open to this site.
func (r RecordRules) checkAccess(c SetChange, note func(string, ...any)) error {
	if c.After == nil {
		return errors.New("the resolver needs at least one network that may ask it")
	}
	var had []string
	if c.Before != nil {
		had = c.Before.Values
	}
	own, _ := netip.ParsePrefix(r.Scope.Prefix)
	covers := func(list []string, p netip.Prefix) bool {
		return slices.ContainsFunc(list, func(v string) bool {
			x := accessNet(v)
			return x.IsValid() && x.Bits() <= p.Bits() && x.Contains(p.Addr())
		})
	}
	if !covers(c.After.Values, own) {
		return errors.New("the devices of this site (" + r.Scope.Prefix + ") would lose their resolver")
	}
	for _, v := range c.After.Values {
		if text, not := strings.CutPrefix(v, "!"); not && accessNet(text).IsValid() && accessNet(text).Overlaps(own) {
			note("The exception %s keeps a part of this site away from the resolver.", v)
		}
		if slices.Contains(had, v) {
			continue
		}
		p := accessNet(v)
		if !p.IsValid() {
			return errors.New("exceptions such as " + v + " change at the resolver")
		}
		if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 19 {
			return errors.New(v + " would open the resolver to strangers, who use open resolvers to attack others")
		}
		if covers(slices.DeleteFunc(slices.Clone(c.After.Values), func(x string) bool { return x == v }), p) {
			note("%s is part of a wider network in the list already.", v)
			continue
		}
		note("%s can ask the resolver.", v)
		if a := p.Addr(); !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			note("%s is a public network. Make sure that all of it is yours.", v)
		}
	}
	for _, v := range had {
		if slices.Contains(c.After.Values, v) {
			continue
		}
		if p := accessNet(v); p.IsValid() && covers(c.After.Values, p) {
			note("%s stays allowed through a wider network in the list.", v)
		} else {
			note("%s can no longer ask the resolver.", v)
		}
	}
	return nil
}
