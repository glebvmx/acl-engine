// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Four independent sets of cuts give 65*65*65*63 TCP cells if considered
// together. The first rule already decides every TCP packet.
func shadowTail(t *testing.T) []byte {
	t.Helper()
	const anyIP = "0.0.0.0/0"
	input := make([]object, 128)
	for i := range input {
		r := fixtureRule("tcp", anyIP, anyIP, 0)
		r["dport"] = []int{0, 65535}
		n := 2*i + 1
		switch {
		case i == 0:
			r["action"] = "deny"
		case i <= 32:
			r["src"] = fmt.Sprintf("192.0.2.%d/32", n)
		case i <= 64:
			r["dst"] = fmt.Sprintf("198.51.100.%d/32", n)
		case i <= 96:
			r["sport"] = []int{n, n}
		default:
			r["dport"] = []int{n, n}
		}
		input[i] = r
	}
	return append(encodeTest(t, input), '\n')
}

func TestShadowTail(t *testing.T) {
	ctx := context.Background()
	data := shadowTail(t)
	if digest(data) != "243d31a2aa7c49fcdb0478593feee7e72b32fb9e1d42fdbdaa0546f6b5098626" {
		t.Fatal("changed tail fixture", digest(data))
	}
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	// The original traversal exhausts even the maximum budget.
	if _, err := unprunedDiff(ctx, all, MaxBudget); err == nil || err.Error() != "budget exhausted" {
		t.Fatal("expected the full partition to exceed the maximum", err)
	}
	var sweep traversalMeter
	live := make([]point, len(all[1]))
	diff, err := compareCells(ctx, all, DefaultBudget, &sweep, live)
	t.Logf("input=%s sweep=%d cells=%d", digest(data), sweep.spent, diff.Cells)
	if err != nil || sweep.spent != 419 || diff.Cells != 3 || len(diff.Shadowing) != 127 {
		t.Fatal("shadow sweep", err, sweep.spent, diff.Cells, len(diff.Shadowing))
	}
	checkDiffBudget(t, all, sweep.spent, diff)
	cost := work{ctx, DefaultBudget - sweep.spent}
	rows, _, err := batchLabels(&cost, all[1], live)
	const exact = 419 + 8256 + 128
	if err != nil || DefaultBudget-cost.left+len(rows) != exact || !sameShadowLabels(rows, 128, diff.Shadowing) {
		t.Fatal("group charges or positions", err)
	}
	for i, row := range rows {
		ref, err := proveShadow(&work{ctx, DefaultBudget}, data, all[1], i)
		if err != nil || !sameJSON(row, ref.report) || (i == 0 && row["status"] != "NONE") || (i > 0 && row["status"] != "FULL") {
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
		got := scanAndRecheckShadows(t, "tail-128", path, exact)
		if !sameShadowLabels(got, 128, diff.Shadowing) {
			t.Fatal("inconsistent checked rows")
		}
		for i, r := range got {
			if r["certificate"] != got[0]["certificate"] || r["binding"] != got[0]["binding"] {
				t.Fatal("split group", i)
			}
		}
	}
}

func TestShadowProtocolBoundary(t *testing.T) {
	const anyIP = "0.0.0.0/0"
	input := []object{
		fixtureRule("tcp", "0.0.0.0/1", anyIP, 0),
		fixtureRule("udp", anyIP, anyIP, 0),
		fixtureRule("tcp", anyIP, anyIP, 0),
		fixtureRule("icmp", anyIP, anyIP, 0),
		fixtureRule("tcp", "203.0.113.2/32", anyIP, 443),
		fixtureRule("icmp", anyIP, "192.0.2.1/32", 0),
		fixtureRule("udp", anyIP, anyIP, 1),
	}
	input[0]["action"] = "deny"
	for _, r := range input {
		if r["protocol"] == "icmp" {
			delete(r, "sport")
			delete(r, "dport")
		} else if r["protocol"] == "tcp" && r["src"] != "203.0.113.2/32" {
			r["dport"] = []int{0, 65535}
		}
	}
	data := encodeTest(t, input)
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	live := make([]point, len(input))
	diff, err := compareCells(ctx, all, DefaultBudget, nil, live)
	want := []Shadow{{2, "partial"}, {4, "full"}, {5, "full"}}
	if err != nil || !sameJSON(diff.Shadowing, want) || live[2][0] != 1<<31 || live[6][3] != 1 {
		t.Fatal("wrong cutoff", err, live, diff.Shadowing)
	}
	ref, err := unprunedDiff(ctx, all, DefaultBudget)
	if err != nil || ref.Cells <= diff.Cells {
		t.Fatal("missing redundant cut", err, ref.Cells, diff.Cells)
	}
	ref.Cells = diff.Cells
	if !sameJSON(ref, diff) {
		t.Fatal("changed decisions, volumes or witnesses", ref, diff)
	}
	if !testing.Short() {
		path := filepath.Join(t.TempDir(), "acl")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if !sameShadowLabels(scanAndRecheckShadows(t, "protocols", path, DefaultBudget), len(input), want) {
			t.Fatal("wrong checked positions")
		}
	}
}
