// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestShadowPortUnion(t *testing.T) {
	// Neither end range reaches the opposite end. The earlier middle
	// range overlaps both, so both later winners are partial.
	const anyIP = "0.0.0.0/0"
	input := make([]object, 128)
	for i := range input {
		n := 2*i + 1
		r := fixtureRule("tcp", anyIP, anyIP, n)
		r["dport"] = []int{0, 19999}
		switch {
		case i == 0:
			r["dport"] = []int{20000, 45000}
		case i == 1:
			r["dport"] = []int{0, 24000}
			r["action"] = "deny"
		case i == 2:
			r["dport"] = []int{42000, 65535}
		case i < 32:
			r["dport"] = []int{n, n}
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
	if digest(data) != "9696a8e0303c2b17f2bae19d879cc77066044c2d53562bbd9af9904dc074e376" {
		t.Fatal("changed port union fixture", digest(data))
	}
	ctx := context.Background()
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	// The unmodified comparison must still traverse 65³ × 63 TCP cells.
	if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
		t.Fatal("full comparison", err)
	}
	var sweep traversalMeter
	live := make([]point, len(input))
	diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
	t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
	if err != nil || sweep.spent != 451 || diff.Cells != 7 || len(diff.Shadowing) != 127 || live[2][3] != 45001 {
		t.Fatal("port union", err, sweep.spent, diff.Cells, len(diff.Shadowing), live[2])
	}
	checkDiffBudget(t, all, sweep.spent, diff)
	cost := work{ctx, DefaultBudget - sweep.spent}
	rows, _, err := batchLabels(&cost, all[1], live)
	const exact = 451 + 8264 + 128
	if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, len(input), diff.Shadowing) {
		t.Fatal("group charges or positions", err)
	}
	checkEdgeWitnesses(t, data, rows, 2)
	for i, row := range rows {
		ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
		if err != nil || !sameJSON(row, ref.report) {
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
		// The full partition used to exhaust its 2,048 leaves on this
		// single position. Check the smaller tree against the original ACL.
		one, err := CheckShadow(ctx, "..", path, 121, DefaultBudget)
		if err != nil || one["status"] != "FULL" || one["index"] != 121 {
			t.Fatal("individual proof", err, one)
		}
		got := scanAndRecheckShadows(t, "port-union-128", path, exact)
		if !sameShadowLabels(got, len(input), diff.Shadowing) {
			t.Fatal("incorrect checked positions")
		}
	}
}

func TestShadowPortUnionGap(t *testing.T) {
	const anyIP = "0.0.0.0/0"
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		want point
	}{
		{"covered", point{}},
		{"one-port", point{0, 0, 39999, 65535}},
		{"subnet", point{1 << 31, 0, 20000, 65535}},
		{"both-ports", point{0, 0, 20000, 65535}},
		{"other-axis", point{0, 0, 20000, 65535}},
		{"other-protocol", point{0, 0, 20000, 65535}},
	} {
		input := make([]object, 6)
		for i := range input {
			input[i] = fixtureRule("tcp", anyIP, anyIP, 0)
			input[i]["dport"] = []int{0, 65535}
		}
		input[0]["sport"] = []int{40000, 65535}
		input[1]["protocol"] = "udp"
		input[2]["sport"] = []int{0, 19999}
		input[2]["action"] = "deny"
		input[3]["dport"] = []int{0, 65534}
		input[4]["sport"] = []int{18000, 39999}
		input[5]["dport"] = []int{65534, 65535}
		switch tc.name {
		case "one-port":
			input[4]["sport"] = []int{18000, 39998}
		case "subnet":
			input[4]["src"] = "0.0.0.0/1"
		case "both-ports":
			input[4]["dport"] = []int{0, 65534}
		case "other-axis":
			input[4]["sport"], input[4]["dport"] = input[4]["dport"], input[4]["sport"]
		case "other-protocol":
			input[4]["protocol"] = "udp"
		}
		data := encodeTest(t, input)
		all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
		if err != nil {
			t.Fatal(err)
		}
		live := make([]point, len(input))
		diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
		if err != nil || live[5] != tc.want {
			t.Fatal(tc.name, err, live)
		}
		ref, err := unprunedDiff(ctx, all, DefaultBudget)
		if err != nil || tc.name == "covered" && ref.Cells <= diff.Cells {
			t.Fatal(tc.name, err, ref.Cells, diff.Cells)
		}
		ref.Cells = diff.Cells
		if !sameJSON(ref, diff) {
			t.Fatal("changed winners, volumes or witnesses", tc.name, ref, diff)
		}
	}
}
