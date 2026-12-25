// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	// A sighting that says the same as the one before is stored again only
	// after this time.
	SightingRepeat = time.Hour
	sightingFresh  = 2 * SightingRepeat
)

var (
	placeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,79}$`)
	statuses  = []string{"NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "TIMEOUT"}
)

// Sighting is one DNS answer that an independent observer, such as probectl,
// saw from another place. It informs people. It never verifies a change, blocks
// one or replaces zonectl's own checks.
type Sighting struct {
	Location, Server, Name, Type, Status string
	Values                               []string
	Observed                             time.Time
}

// Elsewhere is a sighting beside what the change expects.
type Elsewhere struct {
	Sighting
	By     string
	Recent bool
	Agrees bool
}

func NewSighting(s Scope, location, server, name, typ, status, values, observed string, now time.Time) (Sighting, error) {
	out := Sighting{Location: location, Server: server, Type: typ, Status: status, Values: strings.Fields(values)}
	at, err := time.Parse(time.RFC3339, observed)
	if err != nil || at.After(now.Add(30*time.Second)) || now.Sub(at) > 10*time.Minute {
		return out, errors.New("Observed must be a time of the last 10 minutes such as 2026-01-31T22:00:00Z")
	}
	out.Observed = at.UTC()
	host, err := Host(name)
	if err != nil || !dns.IsSubDomain(s.Zone, host) && !dns.IsSubDomain(s.Reverse, host) || typ != "A" && typ != "AAAA" && typ != "PTR" {
		return out, errors.New("Name must be an A, AAAA or PTR name in the zones of this site")
	}
	out.Name = host
	addr, err := netip.ParseAddrPort(server)
	if err != nil || addr.Port() == 0 || !placeName.MatchString(location) || !slices.Contains(statuses, status) {
		return out, errors.New("supply a short Location, the Server as address:port, and a Status of " + strings.Join(statuses, ", "))
	}
	if len(out.Values) > 50 || status != "NOERROR" && len(out.Values) > 0 {
		return out, errors.New("supply up to 50 Values, and none unless the status is NOERROR")
	}
	for i, v := range out.Values {
		if typ != "PTR" {
			ip, err := netip.ParseAddr(v)
			if err != nil || AddressType(v) != typ || ip.Zone() != "" {
				return out, errors.New("an A value is an IPv4 address and an AAAA value an IPv6 address")
			}
			out.Values[i] = ip.String()
			continue
		}
		if out.Values[i], err = Host(v); err != nil {
			return out, errors.New("a PTR value is a host name")
		}
	}
	slices.Sort(out.Values)
	return out, nil
}

// Same tells whether two sightings of one place report the same.
func (s Sighting) Same(o Sighting) bool {
	return s.Location == o.Location && s.Server == o.Server && s.Name == o.Name && s.Type == o.Type && s.Status == o.Status && slices.Equal(s.Values, o.Values)
}

// Names lists the record names of a device.
func (p Plan) Names() []string {
	reverse, _ := dns.ReverseAddr(p.Claim.Address)
	return []string{p.Claim.Name, reverse}
}

// Compare puts sightings beside the published values of a device.
func (p Plan) Compare(list []Elsewhere, now time.Time) []Elsewhere {
	want := map[string]string{AddressType(p.Claim.Address): p.Claim.Address, "PTR": p.Claim.Name}
	for i := range list {
		x := &list[i]
		x.Agrees = x.Status == "NOERROR" && len(x.Values) == 1 && x.Values[0] == want[x.Type]
		x.Recent = now.Sub(x.Observed) < sightingFresh
	}
	return list
}
