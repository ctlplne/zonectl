// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"math/big"
	"net/netip"
	"strings"
	"time"
)

// V6Scope is a narrow, separately authorized address and delegation profile.
// It only describes a dedicated Kea instance with one delegated pool.
type V6Scope struct {
	SubnetID           int
	Subnet, Delegation string
	DelegatedBits      int
}
type V6Lease struct {
	Resource, Type             string
	IAID                       uint32
	Start, PreferredUntil, End int64
	State                      int
}
type IPv6 struct {
	Scope       V6Scope
	Source      Source
	Pools       []string
	Leases      []V6Lease
	Delegations *DelegationUse `json:",omitempty"`
}

func v6Prefix(raw string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(raw)
	if e != nil || p.Masked() != p || !p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() {
		return netip.Prefix{}, errors.New("expected canonical IPv6 network")
	}
	return p, nil
}
func (s V6Scope) Validate() error {
	subnet, e := v6Prefix(s.Subnet)
	pool, e2 := v6Prefix(s.Delegation)
	if e != nil || e2 != nil || subnet.Overlaps(pool) || s.SubnetID <= 0 || s.DelegatedBits < pool.Bits() || s.DelegatedBits > 128 {
		return errors.New("invalid IPv6 subnet or prefix delegation scope")
	}
	return nil
}
func (s V6Scope) Resource(address, kind string, length int) (string, error) {
	if e := s.Validate(); e != nil {
		return "", e
	}
	a, e := netip.ParseAddr(address)
	if e != nil || a.Zone() != "" {
		return "", errors.New("invalid IPv6 address")
	}
	switch kind {
	case "IA_NA", "IA_TA":
		if netip.MustParsePrefix(s.Subnet).Contains(a) && (length == 0 || length == 128) {
			return a.String(), nil
		}
	case "IA_PD":
		if length == s.DelegatedBits && netip.MustParsePrefix(s.Delegation).Contains(a) {
			p := netip.PrefixFrom(a, length)
			if p.Masked() == p {
				return p.String(), nil
			}
		}
	}
	return "", errors.New("lease outside authorized IPv6 scope")
}
func (s V6Scope) ContainsPool(pool string) bool {
	if s.Validate() != nil {
		return false
	}
	subnet := netip.MustParsePrefix(s.Subnet)
	if p, e := v6Prefix(pool); e == nil {
		return p.Bits() >= subnet.Bits() && subnet.Contains(p.Addr())
	}
	x, y, ok := strings.Cut(pool, "-")
	lo, le := netip.ParseAddr(strings.TrimSpace(x))
	hi, he := netip.ParseAddr(strings.TrimSpace(y))
	return ok && le == nil && he == nil && subnet.Contains(lo) && subnet.Contains(hi) && !hi.Less(lo)
}

// Total is a decimal string because even a single pool can exceed 64 bits.
// An unobserved prefix is not evidence of availability.
type DelegationUse struct {
	Total         string
	Active, Other int
}

func (v IPv6) Usage(now time.Time) (DelegationUse, error) {
	var use DelegationUse
	if err := v.Scope.Validate(); err != nil {
		return use, err
	}
	if !v.Source.Fresh(now) || v.Leases == nil {
		return use, errors.New("current IPv6 coverage required")
	}
	pool := netip.MustParsePrefix(v.Scope.Delegation)
	use.Total = new(big.Int).Lsh(big.NewInt(1), uint(v.Scope.DelegatedBits-pool.Bits())).String()
	seen := map[string]bool{}
	for _, l := range v.Leases {
		if seen[l.Resource] || l.Start > now.Unix() || l.Start <= 0 || l.End <= l.Start || l.PreferredUntil < l.Start || l.PreferredUntil > l.End {
			return DelegationUse{}, errors.New("duplicate or inconsistent IPv6 lease")
		}
		seen[l.Resource] = true
		resource, err := V6Query(l.Resource)
		if err != nil {
			return DelegationUse{}, err
		}
		expected, err := v.Scope.Resource(resource.Addr().String(), l.Type, resource.Bits())
		if err != nil || expected != l.Resource {
			return DelegationUse{}, errors.New("lease is outside the delegated scope")
		}
		if l.Type == "IA_PD" {
			if l.State == 0 && now.Unix() < l.End {
				use.Active++
			} else {
				use.Other++
			}
		}
	}
	return use, nil
}

// An address inside a delegated prefix identifies the delegation as a whole.
// This does not establish that a downstream host obtained or used the address.
func V6Query(q string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(q); err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" {
		return netip.PrefixFrom(a, 128), nil
	}
	p, err := netip.ParsePrefix(q)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() {
		return netip.Prefix{}, errors.New("expected an IPv6 address or canonical IPv6 prefix")
	}
	return p, nil
}

func (v IPv6) Filter(query netip.Prefix) IPv6 {
	if v.Leases == nil {
		return v
	}
	out := []V6Lease{}
	for _, l := range v.Leases {
		resource, err := V6Query(l.Resource)
		if err == nil && resource.Overlaps(query) {
			out = append(out, l)
		}
	}
	v.Leases = out
	return v
}
