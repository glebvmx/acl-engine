// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestShadowRectangleUnion(t *testing.T) {
	// Each destination half has a different split and overlap. No rule
	// spans either of these two axes. The lower deny hides all 124 suffixes.
	const anyIP, lower, upper = "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"
	input := make([]object, 128)
	for i := range input {
		n := 2*i + 1
		r := fixtureRule("tcp", anyIP, lower, n)
		r["dport"] = []int{0, 19999}
		switch {
		case i == 0:
			r["dport"], r["action"] = []int{0, 32767}, "deny"
		case i == 1:
			r["dst"], r["dport"] = upper, []int{16000, 65535}
		case i == 2:
			r["dport"] = []int{30000, 65535}
		case i == 3:
			r["dst"], r["action"] = upper, "deny"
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
	if digest(data) != "eed919ccb6fbfb1ec717e16e853b0fa08bcfd7d458d74bce2ff37587d72f0828" {
		t.Fatal("changed rectangle union fixture", digest(data))
	}
	ctx := context.Background()
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	// The lower destination half alone has at least 65³ × 59 TCP cells.
	if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
		t.Fatal("full comparison", err)
	}
	var sweep traversalMeter
	live := make([]point, len(input))
	diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
	t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
	// Three scans, two empty protocols, one source span, two destination
	// halves and three destination port spans per half.
	const scan = 3*129 + 2*8 + 2*5 + 3*5 + 2*(2*3+4*3)
	if err != nil || sweep.spent != scan || diff.Cells != 8 || len(diff.Shadowing) != 126 ||
		live[2] != (point{0, 0, 0, 32768}) || live[3] != (point{0, 128 << 24, 0, 0}) {
		t.Fatal("rectangle union", err, sweep.spent, diff.Cells, len(diff.Shadowing), live[2], live[3])
	}
	checkDiffBudget(t, all, sweep.spent, diff)
	cost := work{ctx, DefaultBudget - sweep.spent}
	rows, _, err := batchLabels(&cost, all[1], live)
	// The two partial labels at indices 2 and 3 add five and seven units.
	const exact = scan + 128*129/2 + 5 + 7 + 128
	if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
		t.Fatal("group charges or positions", err)
	}
	checkEdgeWitnesses(t, data, rows, 2)
	for i, row := range rows {
		ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
		if err != nil || !sameJSON(row, ref.report) || i >= 4 && row["status"] != "FULL" {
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
		got := scanAndRecheckShadows(t, "rectangle-union-128", path, exact)
		if !sameShadowLabels(got, len(input), diff.Shadowing) {
			t.Fatal("incorrect checked positions")
		}
	}
}
