// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Halve each active axis. Rule 1 overlaps the first deny on the last
// port axis. Every later refinement of the first cell is fully hidden.
func volumeInput(dimensions int) []object {
	const lower, upper = "0.0.0.0/1", "128.0.0.0/1"
	count := 1 << dimensions
	lastPort := "sport"
	if dimensions == 4 {
		lastPort = "dport"
	}
	input := make([]object, 128)
	for i := range input {
		r := fixtureRule("tcp", lower, lower, 0)
		r["sport"], r["dport"] = []int{0, 32767}, []int{0, 65535}
		if dimensions == 4 {
			r["dport"] = []int{0, 32767}
		}
		if i < count {
			if i&(count/2) != 0 {
				r["src"] = upper
			}
			if i&(count/4) != 0 {
				r["dst"] = upper
			}
			if i&(count/8) != 0 {
				r["sport"] = []int{32768, 65535}
			}
			if dimensions == 4 && i&1 != 0 {
				r["dport"] = []int{32768, 65535}
			}
			if i == 0 {
				r["action"] = "deny"
			}
			if i == 1 {
				r[lastPort] = []int{30000, 65535}
			}
		} else {
			n := 2*i + 1
			switch i % 4 {
			case 0:
				r["src"] = fmt.Sprintf("10.0.0.%d/32", n)
			case 1:
				r["dst"] = fmt.Sprintf("10.0.1.%d/32", n)
			case 2:
				r["sport"] = []int{n, n}
			case 3:
				r["dport"] = []int{n, n}
			}
		}
		input[i] = r
	}
	return input
}

func TestShadowVolumeUnion(t *testing.T) {
	const base = 3*129 + 2*8 // Three input scans and two empty protocols.
	for _, tc := range []struct {
		name, pin               string
		dimensions, scan, cells int
	}{
		{"three", "bd7ae08fe454abfe36e13fe09ba123ceff508943f2e0ef5b1b81433916959ec3", 3, base + 3*9 + 2*3*5 + 4*3*3 + 8*2*2 + 3 + 6, 11},
		{"four", "f12ff2c5cda0ea82b205149eaa0ca5fb7d4c61e09f2cb93d5ae5c14c087dce61", 4, base + 3*17 + 2*3*9 + 4*3*5 + 8*3*3 + 3, 19},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			input := volumeInput(tc.dimensions)
			data := append(encodeTest(t, input), '\n')
			if digest(data) != tc.pin {
				t.Fatal("volume input changed", digest(data))
			}
			all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
			if err != nil {
				t.Fatal(err)
			}
			// The first deny contains at least 28 isolated refinements per
			// axis. Unpruned comparison needs at least 57^4 cells.
			if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
				t.Fatal("full comparison", err)
			}
			var sweep traversalMeter
			live := make([]point, len(input))
			diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
			t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
			var want point
			want[tc.dimensions-1] = 32768
			count := 1 << tc.dimensions
			if err != nil || sweep.spent != tc.scan || diff.Cells != tc.cells ||
				len(diff.Shadowing) != 128-count+1 || live[1] != want {
				t.Fatal("volume sweep", err, sweep.spent, diff.Cells, len(diff.Shadowing), live[1])
			}
			checkDiffBudget(t, all, sweep.spent, diff)
			cost := work{ctx, DefaultBudget - sweep.spent}
			rows, _, err := batchLabels(&cost, all[1], live)
			exact := tc.scan + 128*129/2 + 3 + 128 // One partial at index 1.
			if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
				t.Fatal("group charges or positions", err)
			}
			checkEdgeWitnesses(t, data, rows, 1)
			for i, row := range rows {
				ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
				if err != nil || !sameJSON(row, ref.report) || i >= count && row["status"] != "FULL" {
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
			if testing.Short() {
				return
			}
			one, err := CheckShadow(ctx, "..", path, 127, DefaultBudget)
			if err != nil || one["status"] != "FULL" || one["index"] != 127 {
				t.Fatal("individual proof", err, one)
			}
			got := scanAndRecheckShadows(t, "volume-"+tc.name+"-128", path, exact)
			if !sameShadowLabels(got, len(input), diff.Shadowing) {
				t.Fatal("incorrect checked positions")
			}
			for i, row := range got {
				if row["certificate"] == nil || row["certificate"] != got[0]["certificate"] ||
					row["binding"] == nil || row["binding"] != got[0]["binding"] || !sameJSON(row["witnesses"], rows[i]["witnesses"]) {
					t.Fatal("group evidence", i)
				}
			}
		})
	}
}
