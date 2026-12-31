// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

var shadowPairs = [...]struct {
	proto string
	first int
}{
	{"udp", 0}, {"icmp", 0}, {"tcp", 2},
}

// The lower half of the first axis can be covered by one half or two
// quarters. All boundaries lie on this four-by-two grid. Check each
// first winner over 8^5 ordered lists, including repeats and nested CIDRs.
func TestShadowAxisPairGrid(t *testing.T) {
	for _, tc := range shadowPairs {
		full := domain(tc.proto)
		a, b := tc.first, tc.first+1
		width, height := full[a].end/4, full[b].end/2
		var choices []box
		for _, span := range []interval{{0, 2 * width}, {2 * width, 4 * width}, {0, width}, {width, 2 * width}} {
			for _, lo := range []uint64{0, height} {
				cell := full
				cell[a], cell[b] = span, interval{lo, lo + height}
				choices = append(choices, cell)
			}
		}
		for n := 0; n < 8*8*8*8*8; n++ {
			var acl [6]rule
			code := n
			for i := range acl[:5] {
				acl[i] = rule{protocol: tc.proto, index: i, bounds: choices[code%len(choices)]}
				code /= len(choices)
			}
			// Distinguish an uncovered cell from a cover at rule five.
			acl[5] = rule{protocol: tc.proto, index: 5, bounds: acl[0].bounds}
			want := 0
			for x := uint64(0); x < full[a].end; x += width {
				for y := uint64(0); y < full[b].end; y += height {
					var p point
					p[a], p[b] = x, y
					first := len(acl)
					for i, r := range acl {
						if r.bounds.contains(p) {
							first = i + 1
							break
						}
					}
					want = max(want, first)
				}
			}
			original := acl
			if got := shadowAxisPrefix(acl[:], full); len(got) != want || acl != original {
				t.Fatal(tc, n, len(got), want, original)
			}
		}
	}
}

func TestShadowAxisPairBounds(t *testing.T) {
	ctx := context.Background()
	for _, tc := range shadowPairs {
		full := domain(tc.proto)
		var base [5]rule
		for i := range base {
			base[i] = rule{protocol: tc.proto, index: i, permit: i%2 == 0, bounds: full}
			if i < 4 {
				for j := 0; j < 2; j++ {
					axis := tc.first + j
					width := full[axis].end / 2
					lo := uint64((i>>j)&1) * width
					base[i].bounds[axis] = interval{lo, lo + width}
				}
			} else {
				for axis, span := range full {
					base[i].bounds[axis].lo = span.end - 1
				}
			}
		}
		// Check the last possible packet when any one dimension or the
		// protocol excludes it. ICMP has no independent port dimensions.
		for gap := -1; gap <= 4; gap++ {
			acl, want := base, base[4].bounds.corner()
			switch gap {
			case -1:
				want = point{}
			case 0, 1:
				v := &acl[3].bounds[gap]
				v.end = (v.lo + v.end) / 2
			case 2, 3:
				if tc.proto == "icmp" {
					continue
				}
				acl[3].bounds[gap].end--
			case 4:
				acl[3].protocol = "tcp"
				if tc.proto == "tcp" {
					acl[3].protocol = "udp"
				}
				if tc.proto == "icmp" {
					acl[3].bounds[2], acl[3].bounds[3] = interval{0, portEnd}, interval{0, portEnd}
				}
			}
			all := policies{1: acl[:]}
			live := make([]point, len(acl))
			diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
			if err != nil || live[4] != want {
				t.Fatal(tc, gap, err, live, want)
			}
			ref, err := unprunedDiff(ctx, all, DefaultBudget)
			if err != nil || gap == -1 && ref.Cells <= diff.Cells || gap != -1 && ref.Cells != diff.Cells {
				t.Fatal(tc, gap, err, ref.Cells, diff.Cells)
			}
			ref.Cells = diff.Cells
			if !sameJSON(ref, diff) {
				t.Fatal("changed winners, volumes or witnesses", tc, gap, ref, diff)
			}
		}
		for _, closing := range []int{32, 33} {
			acl := make([]rule, closing+1)
			copy(acl, base[:3])
			for i := 3; i < closing-1; i++ {
				acl[i] = base[0]
				acl[i].index = i
			}
			copy(acl[closing-1:], base[3:])
			acl[closing-1].index, acl[closing].index = closing-1, closing
			want := 32
			if closing == 33 {
				want = len(acl)
			}
			if got := shadowAxisPrefix(acl, full); len(got) != want {
				t.Fatal("pair cutoff", tc, closing, len(got), want)
			}
		}
	}
}
