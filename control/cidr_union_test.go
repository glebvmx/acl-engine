// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestShadowCIDRUnion(t *testing.T) {
	// The deny owns the third quarter of the destination space. Only
	// the fourth quarter reaches the second rule. The third rule owns
	// the entire lower half, including all 125 subsequent rules.
	const anyIP = "0.0.0.0/0"
	input := make([]object, 128)
	for i := range input {
		n := 2*i + 1
		r := fixtureRule("tcp", anyIP, "0.0.0.0/1", 0)
		r["dport"] = []int{0, 65535}
		switch {
		case i == 0:
			r["dst"], r["action"] = "128.0.0.0/2", "deny"
		case i == 1:
			r["dst"] = "128.0.0.0/1"
		case i == 2:
			// Complete the cover with the lower half.
		case i < 32:
			r["dport"] = []int{n, n}
		case i < 64:
			r["src"] = fmt.Sprintf("192.0.2.%d/32", n)
		case i < 96:
			r["dst"] = fmt.Sprintf("10.0.0.%d/32", n)
		default:
			r["sport"] = []int{n, n}
		}
		input[i] = r
	}
	data := append(encodeTest(t, input), '\n')
	if digest(data) != "57914a4eeeda6c4b0fdbc8f3a56782e429fd224663ee60989e8ad29c7a47257f" {
		t.Fatal("changed CIDR union fixture", digest(data))
	}
	ctx := context.Background()
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	// Full comparison would visit 65³ × 59 cells in the lower half alone.
	if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
		t.Fatal("full comparison", err)
	}
	var sweep traversalMeter
	live := make([]point, len(input))
	diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
	t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
	// Three scans, two empty protocols, one source cell, three destination
	// cells and two port axes with 1, 2 and 1 remaining rules respectively.
	const scan = 3*129 + 2*8 + 2*4 + 4*4 + 2*2*(2+3+2)
	if err != nil || sweep.spent != scan || diff.Cells != 5 || len(diff.Shadowing) != 126 || live[1] != (point{0, 192 << 24, 0, 0}) {
		t.Fatal("CIDR union", err, sweep.spent, diff.Cells, len(diff.Shadowing), live[1])
	}
	checkDiffBudget(t, all, sweep.spent, diff)
	cost := work{ctx, DefaultBudget - sweep.spent}
	rows, _, err := batchLabels(&cost, all[1], live)
	// A single partial label at index 1 adds three units to the prefix scans.
	const exact = scan + 128*129/2 + 3 + 128
	if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
		t.Fatal("group charges or positions", err)
	}
	checkEdgeWitnesses(t, data, rows, 1)
	for i, row := range rows {
		ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
		if err != nil || !sameJSON(row, ref.report) || i >= 3 && row["status"] != "FULL" {
			t.Fatal("single-position reference", i, err, row, ref.report)
		}
	}
	path := filepath.Join(t.TempDir(), "acl")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := CheckShadows(ctx, "..", path, exact-1); got != nil || err == nil || err.Error() != "budget exhausted" {
		t.Fatal("partial result below budget", err)
	}
	if !testing.Short() {
		one, err := CheckShadow(ctx, "..", path, 127, DefaultBudget)
		if err != nil || one["status"] != "FULL" || one["index"] != 127 {
			t.Fatal("individual proof", err, one)
		}
		got := scanAndRecheckShadows(t, "cidr-union-128", path, exact)
		if !sameShadowLabels(got, len(input), diff.Shadowing) {
			t.Fatal("incorrect checked positions")
		}
	}
}

// Prefixes /1 through /32 leave just 255.255.255.255 uncovered.
// A rule on another axis or protocol cannot close the gap.
func TestShadowCIDRGap(t *testing.T) {
	const anyIP = "0.0.0.0/0"
	ctx := context.Background()
	for axis, field := range []string{"src", "dst"} {
		other := []string{"dst", "src"}[axis]
		for _, name := range []string{"covered", "one-host", "one-port", "other-axis", "other-protocol"} {
			input := make([]object, 34)
			var start uint64
			for i := range input {
				r := fixtureRule("udp", anyIP, anyIP, 0)
				r["dport"] = []int{0, 65535}
				if i < 32 {
					r[field] = fmt.Sprintf("%s/%d", address(start), i+1)
					start += ipEnd >> (i + 1)
				}
				input[i] = r
			}
			fill := input[32]
			fill[field], fill["action"] = "255.255.255.255/32", "deny"
			input[33][other] = "192.0.2.1/32"
			var want point
			want[axis], want[1-axis] = ipEnd-1, 0xc0000201
			switch name {
			case "covered":
				want = point{}
			case "one-host":
				fill[field] = "255.255.255.254/32"
			case "one-port":
				fill["sport"], want[2] = []int{0, 65534}, 65535
			case "other-axis":
				fill[field], fill[other] = anyIP, fill[field]
			case "other-protocol":
				fill["protocol"] = "tcp"
			}
			all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: encodeTest(t, input)}, true)
			if err != nil {
				t.Fatal(err)
			}
			live := make([]point, len(input))
			diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
			if err != nil || live[33] != want {
				t.Fatal(field, name, err, live[33], want)
			}
			ref, err := unprunedDiff(ctx, all, DefaultBudget)
			if err != nil || name == "covered" && ref.Cells <= diff.Cells {
				t.Fatal(field, name, err, ref.Cells, diff.Cells)
			}
			ref.Cells = diff.Cells
			if !sameJSON(ref, diff) {
				t.Fatal("changed winners, volumes or witnesses", field, name, ref, diff)
			}
		}
	}
}
