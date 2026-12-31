// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The first two rules decide every TCP packet. The remaining rules
// would split the full comparison into 65 * 65 * 65 * 62 TCP cells.
func TestShadowPortCover(t *testing.T) {
	const anyIP = "0.0.0.0/0"
	input := make([]object, 128)
	for i := range input {
		n := 2*i + 1
		r := fixtureRule("tcp", anyIP, anyIP, n)
		r["dport"] = []int{0, 32767}
		switch {
		case i == 0:
			r["action"] = "deny"
		case i == 1:
			r["dport"] = []int{32768, 65535}
		case i < 32:
			port := n + 32768*(i%2)
			r["dport"] = []int{port, port}
		case i < 64:
			r["src"] = fmt.Sprintf("192.0.2.%d/32", n)
		case i < 96:
			r["dst"] = fmt.Sprintf("198.51.100.%d/32", n)
		default:
			r["sport"] = []int{n, n}
		}
		input[i] = r
	}
	data := append(encodeTest(t, input), '\n')
	if digest(data) != "9c51ed31c83604ba5cf99b07a0142364058f0a2285442aded8ea9df800b1a462" {
		t.Fatal("changed port fixture", digest(data))
	}
	ctx := context.Background()
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
		t.Fatal("expected full comparison to exhaust the budget", err)
	}
	var sweep traversalMeter
	live := make([]point, len(input))
	diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
	t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
	if err != nil || sweep.spent != 430 || diff.Cells != 4 || len(diff.Shadowing) != 126 || live[1][3] != 32768 {
		t.Fatal("port cover", err, sweep.spent, diff.Cells, len(diff.Shadowing), live[1])
	}
	checkDiffBudget(t, all, sweep.spent, diff)
	cost := work{ctx, DefaultBudget - sweep.spent}
	rows, _, err := batchLabels(&cost, all[1], live)
	const exact = 430 + 8256 + 128
	if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
		t.Fatal("group charges or positions", err)
	}
	for i, row := range rows {
		want := "FULL"
		if i < 2 {
			want = "NONE"
		}
		ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
		if err != nil || row["status"] != want || !sameJSON(row, ref.report) {
			t.Fatal("single-position reference", i, err, row)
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
		got := scanAndRecheckShadows(t, "port-cover-128", path, exact)
		if !sameShadowLabels(got, len(input), diff.Shadowing) {
			t.Fatal("incorrect checked positions")
		}
	}
}

func TestShadowPortGap(t *testing.T) {
	const anyIP = "0.0.0.0/0"
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		want point
	}{
		{"covered", point{}},
		{"one-port", point{0, 0, 32767, 443}},
		{"address", point{0, 1 << 31, 0, 443}},
		{"other-port", point{0, 0, 0, 443}},
	} {
		input := []object{
			fixtureRule("tcp", anyIP, anyIP, 0),
			fixtureRule("udp", anyIP, anyIP, 53),
			fixtureRule("tcp", anyIP, anyIP, 0),
			fixtureRule("tcp", anyIP, anyIP, 443),
		}
		input[0]["action"] = "deny"
		input[0]["sport"] = []int{32768, 65535}
		input[0]["dport"] = []int{0, 65535}
		input[2]["sport"] = []int{0, 32767}
		input[2]["dport"] = []int{0, 65535}
		switch tc.name {
		case "one-port":
			input[2]["sport"] = []int{0, 32766}
		case "address":
			input[2]["dst"] = "0.0.0.0/1"
		case "other-port":
			input[2]["dport"] = []int{0, 442}
		}
		data := encodeTest(t, input)
		all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
		if err != nil {
			t.Fatal(err)
		}
		live := make([]point, len(input))
		diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
		if err != nil || live[3] != tc.want || live[1][3] != 53 {
			t.Fatal(tc.name, err, live)
		}
		ref, err := unprunedDiff(ctx, all, DefaultBudget)
		if err != nil || (tc.name == "covered" && ref.Cells <= diff.Cells) {
			t.Fatal(tc.name, err, ref.Cells, diff.Cells)
		}
		ref.Cells = diff.Cells
		if !sameJSON(ref, diff) {
			t.Fatal("changed winners, volumes or witnesses", tc.name, ref, diff)
		}
		if !testing.Short() && tc.name == "one-port" {
			path := filepath.Join(t.TempDir(), "acl")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			got := scanAndRecheckShadows(t, tc.name, path, DefaultBudget)
			if !sameShadowLabels(got, len(input), []Shadow{{3, "partial"}}) {
				t.Fatal("one-port gap lost")
			}
		}
	}
}
