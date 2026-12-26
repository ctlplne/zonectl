// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// An explanation tells what a client of this site gets for a name, and which of
// view, access, policy, zone, forwarding, signatures or cache is the reason.

type ExplainStep struct{ Part, Text string }
type Explained struct {
	Name, Type, From string
	Checked          time.Time
	Result           string
	Steps            []ExplainStep
}

// Reply is one live answer to one question.
type Reply struct {
	Problem    string
	Status     string // NOERROR, NXDOMAIN or another word of the server
	Values     []string
	Alias      string // what the name itself is an alias of
	TTL        uint32 // how much longer a cache keeps this
	Validation string
}

func (r Reply) says() string {
	switch {
	case r.Problem != "":
		return r.Problem
	case len(r.Values) > 0:
		return strings.Join(r.Values, ", ")
	case r.Status == "NXDOMAIN":
		return "no such name"
	case r.Status == "NOERROR":
		return "no record of this type"
	}
	return r.Status
}

// Look is everything that an explanation rests on. A missing part has a problem
// instead, and the explanation says so.
type Look struct {
	Scope      Scope
	Rules      RecordRules
	RulesError string
	Changes    []RecordChange
	Access     bool // the resolver tells who may ask it
	Resolver   Reply
	Authority  Reply // only for names in this site's zones
	Views      []string
	Plan       []Assignment // the last saved address plan, and its time
	Saved      time.Time
}

// allowed applies the access list of the resolver. The longest network that
// holds the address decides, and a leading ! refuses it.
func allowed(list []string, ip netip.Addr) (rule string, ok bool) {
	best := -1
	for _, v := range list {
		text, not := strings.CutPrefix(v, "!")
		p, err := netip.ParsePrefix(text)
		if err != nil {
			if a, e := netip.ParseAddr(text); e == nil {
				p, err = a.Prefix(a.BitLen())
			}
		}
		if err == nil && p.Contains(ip.Unmap()) && p.Bits() > best {
			best, rule, ok = p.Bits(), v, !not
		}
	}
	return rule, ok
}

// reason tells who set something and why, if a change here did.
func (l Look) reason(name, typ string) string {
	for _, c := range slices.Backward(l.Changes) {
		if c.Live() && slices.ContainsFunc(c.Sets, func(x SetChange) bool { return x.Name == name && x.Type == typ && x.After != nil }) {
			by := " " + c.Requester + " asked for it and " + c.Approver + " approved it: " + c.Reason + "."
			if c.Until != nil {
				by += " It ends " + c.Until.Format(time.RFC3339) + "."
			}
			return by
		}
	}
	return ""
}

// Explain works through the parts in the order in which they decide.
func (l Look) Explain(name, typ, from string, now time.Time) Explained {
	out := Explained{Name: name, Type: typ, From: from, Checked: now.UTC(), Steps: []ExplainStep{}}
	step := func(part, format string, a ...any) {
		out.Steps = append(out.Steps, ExplainStep{part, oneDot(fmt.Sprintf(format, a...))})
	}
	result := func(format string, a ...any) {
		if out.Result == "" {
			out.Result = oneDot(fmt.Sprintf(format, a...))
		}
	}
	who := "Clients of this site get"
	if from != "" {
		who = "The client " + from + " gets"
	}
	step("View", "Asked at site %s in the view %s.", l.Scope.Site, l.Scope.View)
	for _, v := range l.Views {
		step("View", "%s", v)
	}
	if l.RulesError != "" {
		step("Zone", "The zones could not be read. %s", l.RulesError)
	}
	if why := l.Rules.Unread[AccessType]; why != "" {
		step("Access", "The resolver does not tell who may ask it. %s", Sentence(why))
	} else if l.Access && l.RulesError == "" {
		var list []string
		for _, r := range l.Rules.Records {
			if r.Type == AccessType {
				list = r.Values
			}
		}
		ip, err := netip.ParseAddr(from)
		switch rule, ok := allowed(list, ip); {
		case err != nil:
			step("Access", "These networks may ask the resolver: %s.", strings.Join(list, ", "))
		case ok:
			step("Access", "%s may ask the resolver, because of %s.", from, rule)
		case rule != "":
			step("Access", "%s may not ask the resolver, because of %s.", from, rule)
			result("%s no answer for any name. Its network may not ask this resolver.", who)
		default:
			step("Access", "%s may not ask the resolver. Only these networks may: %s.", from, strings.Join(list, ", "))
			result("%s no answer for any name. Its network may not ask this resolver.", who)
		}
	}
	ruled := false
	if l.Rules.Policy != "" && l.RulesError == "" {
		rule, ok := RuleFor(l.Rules.Policy, l.Rules.Records, name)
		others := 0
		for _, r := range l.Rules.Records {
			if r.Type == PolicyType && special(Trigger(l.Rules.Policy, r.Name)) {
				others++
			}
		}
		if ok {
			trigger := Readable(strings.TrimSuffix(Trigger(l.Rules.Policy, rule.Name), "."))
			by := l.reason(rule.Name, PolicyType)
			step("Policy", "The rule for %s decides (%s): %s.%s", trigger, strings.Join(rule.Values, ", "), PolicyMeans(rule.Values), by)
			ruled = !slices.Equal(rule.Values, []string{"allow"})
			r := l.Resolver
			late := "The resolver does not follow this rule yet. It loads the policy from time to time, and can repeat an older answer for about a minute."
			switch wider, covered := RuleFor(l.Rules.Policy, slices.DeleteFunc(slices.Clone(l.Rules.Records), func(x Record) bool { return x.Type == PolicyType && x.Name == rule.Name }), name); {
			case ruled && r.Problem == "" && rule.Values[0] != "tcp" && !Obeys(rule.Values, r.Status, r.Values):
				step("Policy", "%s", late)
				result("%s: %s. The policy rule for %s will change that once the resolver has loaded it.", who, r.says(), trigger)
			case ruled:
				result("The policy rule for %s decides, so %s.", trigger, PolicyMeans(rule.Values))
			case covered && wider.Values[0] != "allow" && r.Problem == "" && Obeys(wider.Values, r.Status, r.Values):
				step("Policy", "%s Or this is the real answer.", late)
			}
		} else {
			step("Policy", "No rule of %s covers this name.", l.Rules.Policy)
		}
		if others > 0 {
			step("Policy", "%d more rules look at addresses, clients or name servers. They are not part of this explanation.", others)
		}
	}
	own := l.Rules.zoneOf(name, "")
	z := zoneSets{}
	if l.RulesError == "" {
		z = l.Rules.in(own).sets()
	}
	cut := ""
	if why := l.Rules.Unread[own]; own != "" && why != "" {
		step("Zone", "%s could not be read. %s", own, Sentence(why))
	} else if own != "" && l.RulesError == "" {
		cut = z.cut(own, name)
		if z[name]["NS"] != nil && name != own {
			cut = name
		}
		star := wildcard(z, own, name)
		switch {
		case cut != "":
			step("Zone", "%s is delegated from %s to %s, which answers for this name.", cut, own, strings.Join(points(z[cut]["NS"]), ", "))
		case z[name][typ] != nil:
			step("Zone", "%s has %s for it.", own, strings.Join(z[name][typ].Values, ", "))
		case z[name]["CNAME"] != nil:
			step("Zone", "In %s it is an alias of %s.", own, strings.Join(points(z[name]["CNAME"]), ", "))
		case len(z[name]) > 0:
			step("Zone", "%s has this name, but no %s record for it.", own, typ)
		case star != "":
			step("Zone", "%s has no record for it. The wildcard %s answers instead.", own, star)
		default:
			step("Zone", "%s has no record for it.", own)
		}
	} else if own == "" {
		step("Zone", "It is not in a zone of this site.")
	}
	if why := l.Rules.Unread[ForwardType]; why != "" {
		step("Forwarding", "The resolver does not tell which servers it asks. %s", Sentence(why))
	} else if l.Access && l.RulesError == "" {
		settings := l.Rules.in(l.Scope.Zone).sets()
		best := settings.forwarder(name)
		if best == "" {
			step("Forwarding", "The resolver looks for the responsible servers itself.")
		} else {
			var servers []string
			for _, v := range settings[best][ForwardType].Values {
				_, at, _ := strings.Cut(v, " ")
				servers = append(servers, at)
			}
			by := ""
			if l.Rules.Own[best] {
				by = l.reason(best, ForwardType)
			}
			if best == "." {
				step("Forwarding", "The resolver asks %s for this name, as for every name without another rule.%s", strings.Join(servers, ", "), by)
			} else {
				step("Forwarding", "For names below %s the resolver asks %s.%s", best, strings.Join(servers, ", "), by)
			}
		}
	}
	r := l.Resolver
	switch {
	case r.Problem != "":
		step("Answer", "The resolver gave no usable answer. %s", r.Problem)
	case r.TTL > 0:
		step("Answer", "The resolver says: %s. Caches keep this for up to %s.", r.says(), seconds(int64(r.TTL)))
	default:
		step("Answer", "The resolver says: %s.", r.says())
	}
	if out.Result != "" && !ruled && from != "" {
		step("Answer", "zonectl asked from its own address, so it got an answer that the client does not get.")
	}
	switch r.Validation {
	case Secure:
		step("Signatures", "Signatures prove this answer.")
	case Bogus:
		step("Signatures", "The resolver refuses the answer, because its signatures do not fit.")
		result("%s an error. The signatures of this domain do not fit, so the resolver refuses it.", who)
	}
	if own != "" && cut == "" && !ruled {
		a := l.Authority
		switch {
		case a.Problem != "":
			step("Authority", "The authoritative server gave no usable answer. %s", a.Problem)
		case r.Problem != "":
			step("Authority", "The authoritative server says: %s.", a.says())
			if len(a.Values) > 0 || a.Alias != "" {
				result("%s no answer, although the authoritative server has one. Check the resolver and its forwarding.", who)
			}
		case a.Alias != "" && a.Alias == r.Alias && len(a.Values) == 0:
			step("Authority", "The authoritative server says the same: an alias of %s, which it does not answer itself.", a.Alias)
		case r.Status != a.Status || r.Alias != a.Alias || !slices.Equal(r.Values, a.Values):
			says := a.says()
			if a.Alias != "" && len(a.Values) == 0 {
				says = "an alias of " + a.Alias
			}
			until := now.Add(time.Duration(r.TTL) * time.Second).UTC().Truncate(time.Second).Add(time.Second)
			step("Cache", "The authoritative server says something else: %s. If the resolver still has an older answer, that ends by %s. If they differ after that, look at forwarding, views and rules about addresses.", says, until.Format(time.RFC3339))
			result("%s: %s. The authoritative server already says %s. An older answer in the cache ends by %s.", who, r.says(), says, until.Format(time.RFC3339))
		default:
			step("Authority", "The authoritative server says the same.")
		}
	}
	l.plan(name, typ, step)
	switch {
	case r.Problem != "":
		result("%s no usable answer from the resolver.", who)
	case r.Status != "NOERROR" && r.Status != "NXDOMAIN":
		result("%s the error %s.", who, r.Status)
	default:
		result("%s: %s.", who, r.says())
	}
	return out
}

// planOf names the address plan with its age. It can belong to another product, and
// nobody reads it for an explanation.
func planOf(saved time.Time) string {
	return "The address plan that was saved at " + saved.UTC().Format(time.RFC3339)
}

// plan compares an answer with the saved address plan, which clients never see.
func (l Look) plan(name, typ string, step func(string, string, ...any)) {
	for _, a := range l.Plan {
		want := ""
		switch {
		case a.Name == name && typ == AddressType(a.Address):
			want = a.Address
		case typ == "PTR":
			if reverse, err := dns.ReverseAddr(a.Address); err == nil && reverse == name {
				want = a.Name
			}
		}
		switch {
		case want == "":
		case l.Resolver.Problem != "":
			step("Plan", "%s has %s for it.", planOf(l.Saved), want)
		case slices.Contains(l.Resolver.Values, want):
			step("Plan", "%s says the same.", planOf(l.Saved))
		default:
			step("Plan", "%s has %s for it, so the plan and DNS disagree. Decide with the owner which one is right.", planOf(l.Saved), want)
		}
	}
}
