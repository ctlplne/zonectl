// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// SpaceRequest describes a calculation, never a grant or a claim.
// Each list accepts one address, prefix or inclusive range per line.
type SpaceRequest struct {
	Block, Used, Excluded, Target, TargetUsed string
	Bits                                      int64
}

type Move struct {
	From, To string
	Conflict bool
}

type Capacity struct {
	Block                          string
	Bits                           int
	Total, Blocked, Gaps, FirstGap string
	Split                          []string
	Merge                          string
	Moves                          []Move
	Notes                          []string
}

// Coordinates are offsets from the block's start. Keeping the upper bound
// exclusive allows a range to include the last IPv6 address without wrapping.
type interval struct{ lo, end *big.Int }

func integer(ip netip.Addr) *big.Int { return new(big.Int).SetBytes(ip.AsSlice()) }
func plusOne(x *big.Int) *big.Int    { return new(big.Int).Add(x, big.NewInt(1)) }
func power(n int) *big.Int           { return new(big.Int).Lsh(big.NewInt(1), uint(n)) }
func span(p netip.Prefix) *big.Int   { return power(p.Addr().BitLen() - p.Bits()) }
func at(p netip.Prefix, pos *big.Int) netip.Addr {
	n := integer(p.Addr())
	n.Add(n, pos)
	b := make([]byte, p.Addr().BitLen()/8)
	a, _ := netip.AddrFromSlice(n.FillBytes(b))
	return a
}
func network(raw string) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(strings.TrimSpace(raw))
	if e != nil || p.Masked() != p || p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("use a network prefix with all host bits clear")
	}
	return p, nil
}
func ranges(block netip.Prefix, raw string) ([]interval, error) {
	var out []interval
	bad := errors.New("use an address, aligned prefix or ascending range within the block")
	base := integer(block.Addr())
	offset := func(a netip.Addr) *big.Int { return new(big.Int).Sub(integer(a), base) }
	for _, line := range strings.FieldsFunc(raw, func(c rune) bool { return c == '\n' || c == ',' }) {
		item := strings.TrimSpace(line)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, e := network(item)
			if e != nil || p.Bits() < block.Bits() || !block.Contains(p.Addr()) {
				return nil, bad
			}
			lo := offset(p.Addr())
			out = append(out, interval{lo, new(big.Int).Add(lo, span(p))})
			continue
		}
		left, right, pair := strings.Cut(item, "-")
		if !pair {
			right = left
		}
		a, e1 := netip.ParseAddr(strings.TrimSpace(left))
		b, e2 := netip.ParseAddr(strings.TrimSpace(right))
		if e1 != nil || e2 != nil || a.Is4In6() || b.Is4In6() || !block.Contains(a) || !block.Contains(b) || b.Less(a) {
			return nil, bad
		}
		out = append(out, interval{offset(a), plusOne(offset(b))})
	}
	return out, nil
}

// Union sorted spans without expanding them into addresses or subnets.
func union(list []interval) []interval {
	sorted := slices.Clone(list)
	slices.SortFunc(sorted, func(a, b interval) int { return a.lo.Cmp(b.lo) })
	var result []interval
	for _, v := range sorted {
		if len(result) == 0 || v.lo.Cmp(result[len(result)-1].end) > 0 {
			result = append(result, v)
		} else if last := &result[len(result)-1]; v.end.Cmp(last.end) > 0 {
			last.end = v.end
		}
	}
	return result
}
func edges(p netip.Prefix) []interval {
	// A /31 or /127 is treated as a point-to-point link. Host prefixes
	// have one address. Larger subnets reserve their starting address.
	if p.Addr().BitLen()-p.Bits() < 2 {
		return nil
	}
	limits := []interval{{big.NewInt(0), big.NewInt(1)}}
	if p.Addr().Is4() {
		end := span(p)
		limits = append(limits, interval{new(big.Int).Sub(end, big.NewInt(1)), end})
	}
	return limits
}
func displayRange(p netip.Prefix, group interval) string {
	first := at(p, group.lo)
	last := at(p, new(big.Int).Sub(group.end, big.NewInt(1)))
	if first == last {
		return first.String()
	}
	return first.String() + " – " + last.String()
}

func PreviewSpace(in SpaceRequest) (Capacity, error) {
	p, e := network(in.Block)
	if e != nil {
		return Capacity{}, e
	}
	width := p.Addr().BitLen()
	if in.Bits < int64(p.Bits()) || in.Bits > int64(width) {
		return Capacity{}, errors.New("unit length must fit inside the block and its address family")
	}
	bits := int(in.Bits)
	used, e := ranges(p, in.Used)
	if e != nil {
		return Capacity{}, e
	}
	excluded, e := ranges(p, in.Excluded)
	if e != nil {
		return Capacity{}, e
	}
	out := Capacity{Block: p.String(), Bits: bits, Split: []string{}, Moves: []Move{}, Notes: []string{
		"Planning only. A gap in the supplied data does not prove availability. Check live leases, routing and authority before allocation.",
	}}
	if bits == width {
		limits := edges(p)
		excluded = append(excluded, limits...)
		switch len(limits) {
		case 2:
			out.Notes = append(out.Notes, "The subnet and broadcast addresses are reserved.")
		case 1:
			out.Notes = append(out.Notes, "The first IPv6 address is reserved for subnet-router anycast in this model.")
		default:
			if p.Bits() != width {
				out.Notes = append(out.Notes, "Both endpoints of this point-to-point link are counted.")
			}
		}
	}
	// Round each occupied interval out to the placement unit before merging.
	shift := uint(width - bits)
	var units []interval
	for _, v := range append(slices.Clone(used), excluded...) {
		lo := new(big.Int).Rsh(v.lo, shift)
		high := new(big.Int).Sub(v.end, big.NewInt(1))
		units = append(units, interval{lo, plusOne(high.Rsh(high, shift))})
	}
	count := power(bits - p.Bits())
	blocked, first := new(big.Int), new(big.Int)
	for _, v := range union(units) {
		blocked.Add(blocked, new(big.Int).Sub(v.end, v.lo))
		if first.Cmp(v.lo) == 0 {
			first.Set(v.end)
		}
	}
	out.Total = count.String()
	out.Blocked = blocked.String()
	out.Gaps = new(big.Int).Sub(count, blocked).String()
	if first.Cmp(count) < 0 {
		ip := at(p, new(big.Int).Lsh(first, shift))
		if bits == width {
			out.FirstGap = ip.String()
		} else {
			out.FirstGap = netip.PrefixFrom(ip, bits).String()
		}
	}
	if p.Bits() < width {
		middle := at(p, power(width-p.Bits()-1))
		out.Split = []string{netip.PrefixFrom(p.Addr(), p.Bits()+1).String(), netip.PrefixFrom(middle, p.Bits()+1).String()}
	}
	if strings.TrimSpace(in.Target) == "" {
		if strings.TrimSpace(in.TargetUsed) != "" {
			return Capacity{}, errors.New("a destination is required to check destination conflicts")
		}
		return out, nil
	}
	dest, e := network(in.Target)
	if e != nil || dest.Addr().BitLen() != width || dest.Bits() != p.Bits() || dest.Overlaps(p) {
		return Capacity{}, errors.New("use a disjoint destination with the same family and prefix length")
	}
	taken, e := ranges(dest, in.TargetUsed)
	if e != nil {
		return Capacity{}, errors.New("destination usage must fit the destination block")
	}
	if bits == width {
		taken = append(taken, edges(dest)...)
	}
	taken = union(taken)
	if p.Bits() > 0 {
		parent := netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
		if parent.Contains(dest.Addr()) {
			out.Merge = parent.String()
		}
	}
	for _, v := range used {
		i := sort.Search(len(taken), func(i int) bool { return taken[i].end.Cmp(v.lo) > 0 })
		hit := i < len(taken) && taken[i].lo.Cmp(v.end) < 0
		out.Moves = append(out.Moves, Move{displayRange(p, v), displayRange(dest, v), hit})
	}
	out.Notes = append(out.Notes, "Moves preserve address offsets. Conflicts reflect only supplied destination usage and modeled address reservations. A merge shows the common parent of two sibling blocks. Check ownership and routing separately.")
	return out, nil
}
