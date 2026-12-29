// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecheckDrift(t *testing.T) {
	for _, mode := range []string{"measure", "verify", "profile", "execution", "tracking", "translation", "routing", "forwarding", "equivalent", "shadow", "shadows", "remove"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			keys := strings.Fields("current candidate operator")
			switch mode {
			case "equivalent":
				keys = []string{"current", "candidate"}
			case "remove":
				keys = []string{"current"}
			case "shadow", "shadows":
				keys = []string{"acl"}
			case "execution":
				keys = []string{"snapshot", "query"}
			case "forwarding":
				keys = append(keys, "bindings", "routes", "pin")
			case "routing":
				keys = append(keys, "routes", "query")
			case "translation":
				keys = append(keys, "bindings")
			}
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			paths := make([]string, len(keys))
			pins := object{}
			for i, key := range keys {
				paths[i] = filepath.Join(dir, key)
				write(paths[i], key)
				pins[key] = digest([]byte(key))
			}
			report := filepath.Join(dir, "report")
			write(report, "{}")
			check := func() error {
				return confirmRecheck(context.Background(), mode, paths, pins, report, []byte("{}"))
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
			for i, key := range keys {
				write(paths[i], key+" ")
				if err := check(); err == nil {
					t.Fatal("missed changed input", key)
				}
				write(paths[i], key)
			}
			write(report, "{} ")
			if err := check(); err == nil {
				t.Fatal("missed changed report")
			}
			if err := os.Remove(report); err != nil {
				t.Fatal(err)
			}
			if err := check(); err == nil {
				t.Fatal("missed removed report")
			}
		})
	}
}

func TestShadowList(t *testing.T) {
	ctx := context.Background()
	empty, err := CheckShadows(ctx, "..", "../examples/current.json", DefaultBudget)
	if err != nil || !sameJSON(empty["rules"], []object{}) || !sameJSON(empty["candidate_shadowing"], []Shadow{}) {
		t.Fatal(empty, err)
	}
	spec, err := os.ReadFile("../specs/Lib.antt")
	if err != nil || empty["spec_sha256"] != digest(spec) {
		t.Fatal("empty list lost its core specification", err)
	}
	report := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(report, encodeTest(t, empty), 0600); err != nil {
		t.Fatal(err)
	}
	if status, err := Recheck(ctx, "..", "shadows", []string{"../examples/current.json"}, report, DefaultBudget); err != nil || status != "MATCH" {
		t.Fatal(status, err)
	}
	rows := []object{{"index": 0, "status": "NONE"}, {"index": 1, "status": "PARTIAL"}, {"index": 2, "status": "FULL"}}
	labels := []Shadow{{1, "partial"}, {2, "full"}}
	if !sameShadowLabels(rows, 3, labels) || sameShadowLabels(rows[:2], 3, labels[:1]) ||
		sameShadowLabels(rows, 3, labels[1:]) || sameShadowLabels(rows, 3, []Shadow{labels[0], labels[0]}) ||
		sameShadowLabels([]object{rows[0], rows[1], rows[1]}, 3, labels) {
		t.Fatal("incomplete shadow coverage")
	}
	const path = "../examples/shadow.json"
	for _, n := range []int{-1, 0, 1, MaxBudget + 1} {
		if r, err := CheckShadows(ctx, "..", path, n); err == nil || r != nil {
			t.Fatal("invalid or exhausted budget", n, r, err)
		}
	}
	if testing.Short() {
		return
	}
	// Each /25 is clear. The /24 needs the union of both prior
	// rules, so it still requires an individual proof.
	input := []object{
		fixtureRule("tcp", "0.0.0.0/25", "0.0.0.0/32", 0),
		fixtureRule("tcp", "0.0.0.128/25", "0.0.0.0/32", 0),
		fixtureRule("tcp", "0.0.0.0/24", "0.0.0.0/32", 0),
	}
	data := encodeTest(t, input)
	union := filepath.Join(t.TempDir(), "union")
	if err := os.WriteFile(union, data, 0600); err != nil {
		t.Fatal(err)
	}
	all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
	if err != nil {
		t.Fatal(err)
	}
	var sweep traversalMeter
	live := make([]point, len(input))
	if _, err := compareCells(ctx, all, DefaultBudget, &sweep, live); err != nil {
		t.Fatal(err)
	}
	cost := work{ctx, DefaultBudget - sweep.spent}
	grouped, _, err := batchLabels(&cost, all[1], live)
	if err != nil || len(grouped) != 3 || grouped[0] == nil || grouped[1] == nil || grouped[2] != nil {
		t.Fatal("expected a group followed by an individual proof", err)
	}
	// Pay for the sweep, label selection and the first group only.
	// Exhaustion at index two must not return the first two checked rows.
	budget := DefaultBudget - cost.left + len(all[1])
	if r, err := CheckShadows(ctx, "..", union, budget); r != nil || err == nil || err.Error() != "budget exhausted" {
		t.Fatal("partial shadow list", r, err)
	}
}
