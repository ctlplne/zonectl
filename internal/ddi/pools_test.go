// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"testing"
	"time"
)

func TestPoolUse(t *testing.T) {
	at := time.Unix(1000, 0)
	d := DHCP{Pools: []string{"192.0.2.100 - 192.0.2.149", "192.0.2.200-192.0.2.200"}, Leases: []Lease{
		{Address: "192.0.2.100", End: 2000}, {Address: "192.0.2.200", End: 2000}, {Address: "192.0.2.101", End: 1000}, {Address: "192.0.2.102", End: 2000, State: 1}, {Address: "192.0.2.50", End: 2000}}}
	if size, leased := d.PoolUse(at); size != 51 || leased != 2 {
		t.Fatal(size, leased)
	}
	d.Pools = append(d.Pools, "unreadable")
	if size, leased := d.PoolUse(at); size != 0 || leased != 0 {
		t.Fatal("guessed from an unreadable pool")
	}
}
