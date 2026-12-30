// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

// The port axes each have four buckets. Every rule boundary is on a
// bucket edge, so one packet per cell determines its entire rectangle.
// Check all 20^4 ordered choices, including repeats and mixed axes.
func TestPortPrefixGrid(t *testing.T) {
	const width = portEnd / 4
	full := domain("tcp")
	var choices []box
	for axis := 2; axis <= 3; axis++ {
		for lo := uint64(0); lo < portEnd; lo += width {
			for end := lo + width; end <= portEnd; end += width {
				b := full
				b[axis] = interval{lo, end}
				choices = append(choices, b)
			}
		}
	}
	if len(choices) != 20 {
		t.Fatal("port choices", len(choices))
	}
	for n := 0; n < 160000; n++ {
		var acl [4]rule
		code := n
		for i := range acl {
			acl[i] = rule{protocol: "tcp", index: i, bounds: choices[code%len(choices)]}
			code /= len(choices)
		}
		// A prefix covers the grid once it contains each first winner.
		// A single implicit deny requires retaining the complete ACL.
		want := 0
		for src := uint64(0); src < portEnd; src += width {
			for dst := uint64(0); dst < portEnd; dst += width {
				first := len(acl)
				for j, r := range acl {
					if r.bounds.contains(point{0, 0, src, dst}) {
						first = j + 1
						break
					}
				}
				want = max(want, first)
			}
		}
		original := acl
		got := shadowPortPrefix(acl[:], full)
		if len(got) != want || original != acl {
			t.Fatalf("case %d: got %d, want %d, input %v", n, len(got), want, original)
		}
	}
}
