package ddi

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"time"
)

// PoolUse counts dynamic addresses and the active leases among them. It counts
// nothing if a pool cannot be read.
func (d DHCP) PoolUse(at time.Time) (size, leased int) {
	type span struct{ lo, hi netip.Addr }
	var spans []span
	for _, p := range d.Pools {
		a, b, ok := strings.Cut(p, "-")
		lo, e1 := netip.ParseAddr(strings.TrimSpace(a))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(b))
		if !ok || e1 != nil || e2 != nil || !lo.Is4() || !hi.Is4() || hi.Less(lo) {
			return 0, 0
		}
		l, h := lo.As4(), hi.As4()
		size += int(binary.BigEndian.Uint32(h[:])-binary.BigEndian.Uint32(l[:])) + 1
		spans = append(spans, span{lo, hi})
	}
	for _, l := range d.Leases {
		ip, err := netip.ParseAddr(l.Address)
		if err != nil || l.State != 0 || l.End <= at.Unix() {
			continue
		}
		for _, s := range spans {
			if !ip.Less(s.lo) && !s.hi.Less(ip) {
				leased++
				break
			}
		}
	}
	return size, leased
}
