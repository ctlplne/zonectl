// SPDX-License-Identifier: BUSL-1.1

package ddi

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSparseCapacity(t *testing.T) {
	for _, tc := range []struct {
		req                   SpaceRequest
		total, blocked, first string
	}{
		{SpaceRequest{Block: "192.0.2.0/24", Bits: 32, Used: "192.0.2.1,192.0.2.2-192.0.2.4", Excluded: "192.0.2.0/30\n192.0.2.4"}, "256", "6", "192.0.2.5"},
		{SpaceRequest{Block: "192.0.2.0/24", Bits: 26, Used: "192.0.2.63 - 192.0.2.64"}, "4", "2", "192.0.2.128/26"},
		{SpaceRequest{Block: "192.0.2.0/31", Bits: 32}, "2", "0", "192.0.2.0"},
		{SpaceRequest{Block: "255.255.255.255/32", Bits: 32, Used: "255.255.255.255"}, "1", "1", ""},
		{SpaceRequest{Block: "192.0.2.7/32", Bits: 32}, "1", "0", "192.0.2.7"},
		{SpaceRequest{Block: "2001:db8::/127", Bits: 128}, "2", "0", "2001:db8::"},
		{SpaceRequest{Block: "2001:db8::/128", Bits: 128}, "1", "0", "2001:db8::"},
		{SpaceRequest{Block: "2001:db8::/32", Bits: 64, Used: "2001:db8::1,2001:db8::ffff", Excluded: "2001:db8:0:1::/64"}, "4294967296", "2", "2001:db8:0:2::/64"},
		{SpaceRequest{Block: "2001:db8::/32", Bits: 128, Used: "2001:db8::/33"}, "79228162514264337593543950336", "39614081257132168796771975168", "2001:db8:8000::"},
		{SpaceRequest{Block: "::/0", Bits: 128, Excluded: ":: - ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, "340282366920938463463374607431768211456", "340282366920938463463374607431768211456", ""},
	} {
		out, e := PreviewSpace(tc.req)
		if e != nil || out.Total != tc.total || out.Blocked != tc.blocked || out.FirstGap != tc.first || out.Notes == nil {
			t.Errorf("%+v => %+v %v", tc.req, out, e)
		}
	}
}

func TestMoveConflictAndSplit(t *testing.T) {
	input := SpaceRequest{Block: "192.0.2.0/25", Bits: 32, Used: "192.0.2.7,192.0.2.15-192.0.2.30", Target: "192.0.2.128/25", TargetUsed: "192.0.2.134,192.0.2.158"}
	out, e := PreviewSpace(input)
	if e != nil || !slices.Equal(out.Split, []string{"192.0.2.0/26", "192.0.2.64/26"}) || out.Merge != "192.0.2.0/24" ||
		len(out.Moves) != 2 || out.Moves[0].Conflict || out.Moves[0].To != "192.0.2.135" || !out.Moves[1].Conflict {
		t.Fatal(out, e)
	}
	input.Target, input.TargetUsed = "198.51.100.0/25", ""
	out, e = PreviewSpace(input)
	if e != nil || out.Merge != "" || out.Moves[1].Conflict {
		t.Fatal(out, e)
	}
	for _, bad := range []SpaceRequest{
		{Block: "192.0.2.1/24", Bits: 30}, {Block: "192.0.2.0/24", Bits: 23}, {Block: "192.0.2.0/24", Bits: 33},
		{Block: "::/0", Bits: -1}, {Block: "::ffff:192.0.2.0/120", Bits: 128},
		{Block: "192.0.2.0/24", Bits: 32, Used: "192.0.2.7-192.0.2.6"},
		{Block: "192.0.2.0/24", Bits: 32, Used: "198.51.100.1"},
		{Block: "192.0.2.0/24", Bits: 32, Excluded: "192.0.2.0/23"},
		{Block: "192.0.2.0/24", Bits: 32, Target: "192.0.2.0/24"},
		{Block: "192.0.2.0/24", Bits: 32, Target: "2001:db8::/24"},
		{Block: "192.0.2.0/24", Bits: 32, Target: "198.51.100.0/24", TargetUsed: "192.0.2.1"},
		{Block: "192.0.2.0/24", Bits: 32, TargetUsed: "192.0.2.2"},
	} {
		if _, e := PreviewSpace(bad); e == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestPrefixCountsByEnumeration(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	for trial := 0; trial < 900; trial++ {
		bits := 24 + rng.IntN(9)
		size := 1 << (32 - bits)
		counts := make([]bool, 256/size)
		if bits == 32 {
			counts[0], counts[255] = true, true
		}
		var intervals []string
		for n := rng.IntN(24); n > 0; n-- {
			a := rng.IntN(256)
			b := min(255, a+rng.IntN(40))
			intervals = append(intervals, fmt.Sprintf("192.0.2.%d-192.0.2.%d", a, b))
			for i := a; i <= b; i++ {
				counts[i/size] = true
			}
		}
		used := 0
		gap := ""
		for i, busy := range counts {
			if busy {
				used++
			} else if gap == "" {
				gap = fmt.Sprintf("192.0.2.%d", i*size)
				if bits < 32 {
					gap += "/" + strconv.Itoa(bits)
				}
			}
		}
		got, e := PreviewSpace(SpaceRequest{Block: "192.0.2.0/24", Bits: int64(bits), Used: strings.Join(intervals, ",")})
		if e != nil || got.Blocked != strconv.Itoa(used) || got.FirstGap != gap || got.Gaps != strconv.Itoa(len(counts)-used) {
			t.Fatalf("trial %d: want %d blocked and gap %s, got %+v %v", trial, used, gap, got, e)
		}
	}
}
