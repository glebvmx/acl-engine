// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

// Two address halves and four overlapping or adjacent port ranges.
// Enumerate all 8^5 ordered lists. A repeated sixth rule makes a cover
// first reached at position five distinguishable from an uncovered cell.
func TestRectanglePrefixGrid(t *testing.T) {
	full := domain("tcp")
	const width = portEnd / 4
	var choices []box
	for _, lo := range []uint64{0, ipEnd / 2} {
		for _, ports := range []interval{{0, 2 * width}, {2 * width, portEnd}, {0, 3 * width}, {width, portEnd}} {
			b := full
			b[0], b[2] = interval{lo, lo + ipEnd/2}, ports
			choices = append(choices, b)
		}
	}
	for n := 0; n < 8*8*8*8*8; n++ {
		var acl [6]rule
		code := n
		for i := range acl {
			acl[i] = rule{protocol: "tcp", index: i, bounds: choices[code%len(choices)]}
			code /= len(choices)
		}
		acl[5].bounds = acl[0].bounds
		want := 0
		for src := uint64(0); src < ipEnd; src += ipEnd / 2 {
			for sport := uint64(0); sport < portEnd; sport += width {
				first := len(acl)
				for i, r := range acl {
					if r.bounds.contains(point{src, 0, sport, 0}) {
						first = i + 1
						break
					}
				}
				want = max(want, first)
			}
		}
		original := acl
		got := shadowAxisPrefix(acl[:], full)
		if len(got) != want || acl != original {
			t.Fatalf("case %d: got %d, want %d, input %v", n, len(got), want, original)
		}
	}
}

func TestShadowRectangleGap(t *testing.T) {
	ctx := context.Background()
	last := point{ipEnd - 1, ipEnd - 1, portEnd - 1, portEnd - 1}
	for ip := 0; ip < 2; ip++ {
		for port := 2; port < 4; port++ {
			var base [5]rule
			for i := range base {
				r := rule{protocol: "udp", index: i, permit: i%2 == 0, bounds: domain("udp")}
				if i < 4 {
					addr, start := uint64(i/2)*(ipEnd/2), uint64(i%2)*(portEnd/2)
					r.bounds[ip] = interval{addr, addr + ipEnd/2}
					r.bounds[port] = interval{start, start + portEnd/2}
				} else {
					for dim, x := range last {
						r.bounds[dim] = interval{x, x + 1}
					}
				}
				base[i] = r
			}
			for _, gap := range []int{-1, 0, 1, 2, 3, 4} {
				acl, want := base, last
				switch gap {
				case -1:
					want = point{}
				case 0, 1:
					v := &acl[3].bounds[gap]
					v.end = (v.lo + v.end) / 2
				case 2, 3:
					acl[3].bounds[gap].end--
				case 4:
					acl[3].protocol = "tcp"
				}
				all := policies{1: acl[:]}
				live := make([]point, len(acl))
				diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
				if err != nil || live[4] != want {
					t.Fatal(ip, port, gap, err, live)
				}
				ref, err := unprunedDiff(ctx, all, DefaultBudget)
				if err != nil || gap == -1 && ref.Cells <= diff.Cells || gap != -1 && ref.Cells != diff.Cells {
					t.Fatal(ip, port, gap, err, ref.Cells, diff.Cells)
				}
				ref.Cells = diff.Cells
				if !sameJSON(ref, diff) {
					t.Fatal("changed winners, volumes or witnesses", ip, port, gap, ref, diff)
				}
			}
		}
	}
}

func TestShadowRectangleLimit(t *testing.T) {
	full := domain("tcp")
	for _, closing := range []int{32, 33} {
		// A full lower /1 plus two complementary port ranges on the
		// upper /1. Repeat the lower /1 before the closing rule.
		acl := make([]rule, closing+1)
		for i := range acl {
			acl[i] = rule{protocol: "tcp", index: i, bounds: full}
			acl[i].bounds[0].end = ipEnd / 2
		}
		acl[1].bounds[0] = interval{ipEnd / 2, ipEnd}
		acl[1].bounds[3].end = portEnd - 1
		acl[closing-1].bounds[0] = interval{ipEnd / 2, ipEnd}
		acl[closing-1].bounds[3].lo = portEnd - 1
		want := 32
		if closing == 33 {
			want = len(acl)
		}
		if got := shadowAxisPrefix(acl, full); len(got) != want {
			t.Fatal("rectangle cutoff", closing, len(got), want)
		}
		// A one-axis cover keeps its original unbounded scan.
		acl[closing-1].bounds[3] = full[3]
		if got := shadowAxisPrefix(acl, full); len(got) != closing {
			t.Fatal("one-axis cutoff", closing, len(got))
		}
	}
}
