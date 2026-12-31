// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Four address quadrants, or two source port halves with different
// destination port overlaps. The first deny hides every suffix rule.
func axisPairInput(ports bool) []object {
	const anyIP, lower, upper = "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"
	input := make([]object, 128)
	for i := range input {
		r := fixtureRule("tcp", lower, lower, 0)
		r["dport"] = []int{0, 65535}
		if ports {
			r["src"], r["dst"] = anyIP, anyIP
			r["sport"], r["dport"] = []int{0, 32767}, []int{0, 32767}
			switch i {
			case 1:
				r["sport"], r["dport"] = []int{32768, 65535}, []int{16000, 65535}
			case 2:
				r["dport"] = []int{30000, 65535}
			case 3:
				r["sport"], r["dport"] = []int{32768, 65535}, []int{0, 19999}
			}
		} else {
			switch i {
			case 1:
				r["src"], r["dst"] = upper, upper
			case 2:
				r["dst"] = upper
			case 3:
				r["src"] = upper
			}
		}
		n := 2*i + 1
		switch {
		case i < 4:
			if i == 0 || i == 3 {
				r["action"] = "deny"
			}
		case i < 32:
			r["dport"] = []int{n, n}
		case i < 64:
			r["src"] = fmt.Sprintf("10.0.0.%d/32", n)
		case i < 96:
			r["dst"] = fmt.Sprintf("10.0.1.%d/32", n)
		default:
			r["sport"] = []int{n, n}
		}
		input[i] = r
	}
	return input
}

func TestShadowAxisPairUnion(t *testing.T) {
	const base = 3*129 + 2*8 // Three input scans and two empty protocols.
	for _, tc := range []struct {
		name, sha            string
		scan, cells, partial int
	}{
		{"addresses", "0dcd1aba3eec9ee0da22bd5abd0a7248ed95a0ea486180303c58224be2159ce6", base + 3*5 + 2*3*3 + 4*2*2*2, 6, 0},
		{"ports", "242d8d19acf4ccbc9a93413380d7bb9aa21542d7c955130524804fb6c56dbf6b", base + 2*2*5 + 3*5 + 2*4*3, 8, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			input := axisPairInput(tc.name == "ports")
			data := append(encodeTest(t, input), '\n')
			if digest(data) != tc.sha {
				t.Fatal("changed axis pair fixture", digest(data))
			}
			all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
			if err != nil {
				t.Fatal(err)
			}
			// The first quadrant alone yields at least 65³ × 57 cells in the
			// unpruned traversal, even though all its suffixes are hidden.
			if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
				t.Fatal("full comparison", err)
			}
			var sweep traversalMeter
			live := make([]point, len(input))
			diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
			t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
			if err != nil || sweep.spent != tc.scan || diff.Cells != tc.cells || len(diff.Shadowing) != 124+tc.partial {
				t.Fatal("pair sweep", err, sweep.spent, diff.Cells, len(diff.Shadowing))
			}
			checkDiffBudget(t, all, sweep.spent, diff)
			cost := work{ctx, DefaultBudget - sweep.spent}
			rows, _, err := batchLabels(&cost, all[1], live)
			exact := tc.scan + 128*129/2 + 128
			if tc.partial != 0 {
				exact += 5 + 7 // Indices 2 and 3 have both blocked and live packets.
			}
			if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
				t.Fatal("group charges or positions", err)
			}
			checkEdgeWitnesses(t, data, rows, tc.partial)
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
			if testing.Short() {
				return
			}
			one, err := CheckShadow(ctx, "..", path, 127, DefaultBudget)
			if err != nil || one["status"] != "FULL" || one["index"] != 127 {
				t.Fatal("individual proof", err, one)
			}
			got := scanAndRecheckShadows(t, tc.name+"-128", path, exact)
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
