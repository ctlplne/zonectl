package ddi

import (
	"errors"
	"net/netip"
	"strings"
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
	Scope  V6Scope
	Source Source
	Pools  []string
	Leases []V6Lease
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
