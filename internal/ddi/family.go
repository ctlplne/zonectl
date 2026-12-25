// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// A site manages one subnet, either IPv4 or IPv6. A network with both has two
// sites, which may share the forward zone and the device names in it.

// V6 tells whether this site manages an IPv6 subnet.
func (s Scope) V6() bool {
	p, err := netip.ParsePrefix(s.Prefix)
	return err == nil && p.Addr().Is6()
}

// AddressType is the record type of the forward name of an address.
func AddressType(address string) string {
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() {
		return "AAAA"
	}
	return "A"
}

// Beside reports whether a record is the other address type of a dual-stack
// name. It is the only record that may share a name with ours.
func (r Record) Beside(typ string) bool {
	return typ == "A" && r.Type == "AAAA" || typ == "AAAA" && r.Type == "A"
}

// DUID returns the canonical form of a DHCPv6 client identifier.
func DUID(s string) (string, error) {
	text := strings.ToLower(strings.TrimSpace(s))
	if strings.ContainsAny(text, ":-") {
		// With separators every byte needs two digits, or the split is unclear.
		for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == '-' }) {
			if len(part) != 2 {
				return "", errors.New("invalid DUID")
			}
		}
	}
	raw, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(text))
	if err != nil || len(raw) < 3 || len(raw) > 130 || strings.Trim(string(raw), "\x00") == "" {
		return "", errors.New("invalid DUID")
	}
	out := make([]string, len(raw))
	for i := range raw {
		out[i] = hex.EncodeToString(raw[i : i+1])
	}
	return strings.Join(out, ":"), nil
}

// Identifier returns the canonical device identifier of this site: a MAC
// address for IPv4 and a DUID for IPv6.
func (s Scope) Identifier(raw string) (string, error) {
	if s.V6() {
		return DUID(raw)
	}
	return MAC(raw)
}

// resolverOptions names the DHCP options for the DNS server and domain.
func (s Scope) resolverOptions() (server, domain string) {
	if s.V6() {
		return "dns-servers", "domain-search"
	}
	return "domain-name-servers", "domain-name"
}

// PoolRange reads a Kea pool, which is a range or a prefix.
func PoolRange(pool string) (lo, hi netip.Addr, err error) {
	bad := errors.New("unreadable pool")
	if a, b, ok := strings.Cut(pool, "-"); ok {
		lo, e1 := netip.ParseAddr(strings.TrimSpace(a))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(b))
		if e1 != nil || e2 != nil || lo.BitLen() != hi.BitLen() || hi.Less(lo) {
			return lo, hi, bad
		}
		return lo, hi, nil
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(pool))
	if err != nil || p.Masked() != p {
		return lo, hi, bad
	}
	raw := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 1 << (7 - bit%8)
	}
	hi, _ = netip.AddrFromSlice(raw)
	return p.Addr(), hi, nil
}

// ReverseAddress reads the address from a reverse name. It returns an empty
// text for a name that stands for no single address.
func ReverseAddress(owner string) string {
	if digits, ok := strings.CutSuffix(owner, ".ip6.arpa."); ok {
		parts := strings.Split(digits, ".")
		slices.Reverse(parts)
		text := strings.Join(parts, "")
		if raw, err := hex.DecodeString(text); err == nil && len(raw) == 16 && len(parts) == 32 {
			ip, _ := netip.AddrFromSlice(raw)
			return ip.String()
		}
		return ""
	}
	reversed, ok := strings.CutSuffix(owner, ".in-addr.arpa.")
	if !ok {
		return ""
	}
	parts := strings.Split(reversed, ".")
	slices.Reverse(parts)
	ip, err := netip.ParseAddr(strings.Join(parts, "."))
	if err != nil || !ip.Is4() {
		return ""
	}
	return ip.String()
}
