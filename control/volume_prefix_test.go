// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"
)

func volumeHalves(mask int) []rule {
	var rules []rule
	for bits := 0; bits < 16; bits++ {
		if bits&mask != bits {
			continue
		}
		b := domain("udp")
		for axis, span := range b {
			if mask&(1<<axis) == 0 {
				continue
			}
			if bits&(1<<axis) == 0 {
				b[axis].end = span.end / 2
			} else {
				b[axis].lo = span.end / 2
			}
		}
		rules = append(rules, rule{protocol: "udp", index: len(rules), permit: bits%2 == 0, bounds: b})
	}
	return rules
}

// Every boundary lies on a half. Each mask can widen even positions
// across one axis or replace odd positions by a duplicate. Compare with
// the first matching rule for each of the 16 possible packet classes.
func TestShadowVolumeGrid(t *testing.T) {
	full := domain("udp")
	base := volumeHalves(15)
	for mask := 0; mask < 1<<16; mask++ {
		var acl [17]rule
		copy(acl[:], base)
		for i := range base {
			if mask&(1<<i) == 0 {
				continue
			}
			if i%2 == 0 {
				axis := (i / 2) % 4
				acl[i].bounds[axis] = full[axis]
			} else {
				acl[i].bounds = base[i-1].bounds
			}
		}
		acl[16] = acl[0]
		acl[16].index = 16
		want := 0
		for _, cell := range base {
			p, first := cell.bounds.corner(), len(acl)
			for i, r := range acl {
				if r.bounds.contains(p) {
					first = i + 1
					break
				}
			}
			want = max(want, first)
		}
		original := acl
		if got := shadowAxisPrefix(acl[:], full); len(got) != want || acl != original {
			t.Fatal(mask, len(got), want, original)
		}
	}
}

func TestShadowVolumeBounds(t *testing.T) {
	ctx := context.Background()
	full := domain("udp")
	// All four triples and the full four-axis cover.
	for _, mask := range []int{7, 11, 13, 14, 15} {
		base := volumeHalves(mask)
		n := len(base)
		target := rule{protocol: "udp", index: n, bounds: full}
		for axis, span := range full {
			target.bounds[axis].lo = span.end - 1
		}
		for gap := -1; gap <= 4; gap++ {
			acl := make([]rule, n+1)
			copy(acl, base)
			acl[n] = target
			want := target.bounds.corner()
			switch gap {
			case -1:
				want = point{}
			case 0, 1:
				v := &acl[n-1].bounds[gap]
				v.end = (v.lo + v.end) / 2
			case 2, 3:
				acl[n-1].bounds[gap].end--
			case 4:
				acl[n-1].protocol = "tcp"
			}
			all := policies{1: acl}
			live := make([]point, len(acl))
			diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
			if err != nil || live[n] != want {
				t.Fatal(mask, gap, err, live[n], want)
			}
			ref, err := unprunedDiff(ctx, all, DefaultBudget)
			if err != nil || gap == -1 && ref.Cells <= diff.Cells || gap != -1 && ref.Cells != diff.Cells {
				t.Fatal(mask, gap, err, ref.Cells, diff.Cells)
			}
			ref.Cells = diff.Cells
			if !sameJSON(ref, diff) {
				t.Fatal("changed winners, volumes or witnesses", mask, gap)
			}
		}
		for _, closing := range []int{32, 33} {
			acl := make([]rule, closing+1)
			copy(acl, base[:n-1])
			for i := n - 1; i < closing-1; i++ {
				acl[i] = base[0]
				acl[i].index = i
			}
			acl[closing-1], acl[closing] = base[n-1], target
			acl[closing-1].index, acl[closing].index = closing-1, closing
			want := 32
			if closing == 33 {
				want = len(acl)
			}
			if got := shadowAxisPrefix(acl, full); len(got) != want {
				t.Fatal("rule cutoff", mask, closing, len(got), want)
			}
		}
		// Keep the established one- and two-axis precedence even when
		// a shorter cover would be possible with additional dimensions.
		for _, earlier := range []int{1, 3} {
			acl := append(base, volumeHalves(earlier)...)
			acl = append(acl, target)
			for i := n; i < len(acl); i++ {
				acl[i].index = i
			}
			if got := shadowAxisPrefix(acl, full); len(got) != len(acl)-1 {
				t.Fatal("cover precedence", mask, earlier, len(got))
			}
		}
	}
}

func TestShadowVolumeSplitLimit(t *testing.T) {
	full := domain("udp")
	for _, extra := range []bool{false, true} {
		var acl []rule
		add := func(src, dst, sport interval) {
			b := full
			b[0], b[1], b[2] = src, dst, sport
			acl = append(acl, rule{protocol: "udp", index: len(acl), bounds: b})
		}
		// Each source /3 needs two lower-destination bands and six
		// upper-destination bands. This costs exactly 63 splits.
		low, high := interval{0, ipEnd / 2}, interval{ipEnd / 2, ipEnd}
		for lo := uint64(0); lo < ipEnd; lo += ipEnd / 8 {
			src := interval{lo, lo + ipEnd/8}
			if extra && src.end == ipEnd {
				add(src, low, interval{0, 1})
				add(src, low, interval{1, portEnd / 2})
			} else {
				add(src, low, interval{0, portEnd / 2})
			}
		}
		add(full[0], low, interval{portEnd / 2, portEnd})
		for i := uint64(0); i < 6; i++ {
			add(full[0], high, interval{i * portEnd / 6, (i + 1) * portEnd / 6})
		}
		want := len(acl)
		add(full[0], high, interval{portEnd - 1, portEnd})
		if extra {
			want = len(acl) // The 64th split must keep even the hidden tail.
		}
		if got := shadowAxisPrefix(acl, full); len(got) != want {
			t.Fatal("split cutoff", extra, len(got), want)
		}
	}
}
