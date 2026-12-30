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
	checkPrefixGrid(t, choices, 2)
}

// All /0, /1 and /2 blocks on either address axis. Count the /0 choice
// on each axis separately, for 14^4 ordered lists.
func TestCIDRPrefixGrid(t *testing.T) {
	var choices []box
	for axis := 0; axis <= 1; axis++ {
		for width := uint64(ipEnd); width >= ipEnd/4; width /= 2 {
			for lo := uint64(0); lo < ipEnd; lo += width {
				b := domain("tcp")
				b[axis] = interval{lo, lo + width}
				choices = append(choices, b)
			}
		}
	}
	if len(choices) != 14 {
		t.Fatal("CIDR choices", len(choices))
	}
	checkPrefixGrid(t, choices, 0)
}

func checkPrefixGrid(t *testing.T, choices []box, axis int) {
	t.Helper()
	full := domain("tcp")
	end := full[axis].end
	pairs := len(choices) * len(choices)
	for n := 0; n < pairs*pairs; n++ {
		var acl [4]rule
		code := n
		for i := range acl {
			acl[i] = rule{protocol: "tcp", index: i, bounds: choices[code%len(choices)]}
			code /= len(choices)
		}
		// A prefix covers the grid once it contains each first winner.
		// A single implicit deny requires retaining the complete ACL.
		want := 0
		for src := uint64(0); src < end; src += end / 4 {
			for dst := uint64(0); dst < end; dst += end / 4 {
				var packet point
				packet[axis], packet[axis+1] = src, dst
				first := len(acl)
				for j, r := range acl {
					if r.bounds.contains(packet) {
						first = j + 1
						break
					}
				}
				want = max(want, first)
			}
		}
		original := acl
		got := shadowAxisPrefix(acl[:], full)
		if len(got) != want || original != acl {
			t.Fatalf("case %d: got %d, want %d, input %v", n, len(got), want, original)
		}
	}
}
