// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A deny covers the lower half of each /24. The following permit can
// win only in the upper half. Extra hosts alternate between the halves.
func groupedShadowInput(n, pairs int) []object {
	const dst = "203.0.113.8/32"
	input := make([]object, n)
	for i := range input {
		var src string
		switch {
		case pairs == 0:
			src = fmt.Sprintf("198.51.100.%d/32", i)
			if i == 0 {
				src = "192.0.2.0/25"
			}
		case i < 2*pairs:
			src = fmt.Sprintf("10.0.%d.0/%d", i/2, 25-i%2)
		default:
			j := i - 2*pairs
			src = fmt.Sprintf("10.0.%d.%d/32", j/32, (j%32)/2+128*(j%2))
		}
		input[i] = fixtureRule("tcp", src, dst, 8443)
		if i == 0 || (i < 2*pairs && i%2 == 0) {
			input[i]["action"] = "deny"
		}
	}
	return input
}

func TestShadowGrouping(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		size, pairs int
		pin         string
	}{
		{"unequal-128", 128, 0, "fa6f05d4dfa2c7551c6da285d14af28ef9a0e20594e20034fd362dc4579ab181"},
		{"lower-128", 128, 64, "08d71645fad2b883a823a57b97e28be28679bb32370f5ab3cafbd2fcc9483f7b"},
		{"mixed-128", 128, 32, ""},
		{"mixed-131", 131, 32, ""},
		{"mixed-1024", 1024, 32, "5bc4ae11a6d5c8e4267c8c889ed5ab5f3b7657f8addb8edc789212488b7b0cf9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := append(encodeTest(t, groupedShadowInput(tc.size, tc.pairs)), '\n')
			if tc.pin != "" && digest(data) != tc.pin {
				t.Fatal("changed regression input", digest(data))
			}
			all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
			if err != nil {
				t.Fatal(err)
			}
			rules := all[1]
			live := make([]point, len(rules))
			var sweep traversalMeter
			diff, err := compareCells(ctx, all, MaxBudget, &sweep, live)
			if err != nil {
				t.Fatal(err)
			}
			cost := work{ctx, MaxBudget - sweep.spent}
			rows, terms, err := batchLabels(&cost, rules, live)
			if err != nil || !sameShadowLabels(rows, tc.size, diff.Shadowing) {
				t.Fatal("incomplete group", err)
			}
			checkEdgeWitnesses(t, data, rows, tc.pairs)
			for i, row := range rows {
				want := "NONE"
				if tc.pairs != 0 && i >= 2*tc.pairs {
					want = "FULL"
				} else if i < 2*tc.pairs && i%2 == 1 {
					want = "PARTIAL"
					if rules[i-1].bounds.contains(live[i]) || !rules[i-1].bounds.contains(rules[i].bounds.corner()) {
						t.Fatal("incorrect lower-half witness", i)
					}
				}
				// This independent partition search never contributes work
				// to the scan. Do not launch one compiler per position.
				ref, err := proveShadow(&work{ctx, MaxBudget}, data, rules, i)
				if err != nil || row["status"] != want || !sameJSON(row, ref.report) {
					t.Fatal("single-rule reference", i, err, row, ref.report)
				}
			}
			group, err := batchShadowProof(data, rules, 0, terms)
			if err != nil || len(group.claim) > 4<<20 || len(group.binding) > 4<<20 {
				t.Fatal("invalid group", err)
			}
			needed := MaxBudget - cost.left + len(rules)
			t.Logf("input=%s sweep=%d labels=%d group=%d total=%d claim=%d binding=%d",
				digest(data), sweep.spent, needed-sweep.spent-len(rules), len(rules), needed, len(group.claim), len(group.binding))
			path := filepath.Join(t.TempDir(), "acl")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			refuse := func(budget int) {
				t.Helper()
				if result, err := CheckShadows(ctx, "..", path, budget); result != nil || err == nil || err.Error() != "budget exhausted" {
					t.Fatal("expected UNKNOWN with no partial list", budget, err)
				}
			}
			if tc.size == MaxRules {
				// The 1,024-rule sweep alone exceeds the default budget.
				if sweep.spent <= DefaultBudget || needed != 1_627_074 || needed > MaxBudget {
					t.Fatal("unexpected large-list charges", sweep.spent, needed)
				}
				refuse(DefaultBudget)
			} else if needed > DefaultBudget {
				t.Fatal("group exceeds default budget", needed)
			}
			refuse(needed - 1)
			if testing.Short() {
				return
			}
			got := scanAndRecheckShadows(t, tc.name, path, needed)
			if !sameShadowLabels(got, tc.size, diff.Shadowing) {
				t.Fatal("incorrect checked positions")
			}
			claim := ".work/" + digest([]byte(group.claim)) + ".antt"
			binding := ".work/" + digest([]byte(group.binding)) + ".antt"
			for i, row := range got {
				if row["certificate"] != claim || row["binding"] != binding || !sameJSON(row["witnesses"], rows[i]["witnesses"]) {
					t.Fatal("group binding or witness changed", i)
				}
			}
		})
	}
}

func TestShadowPins(t *testing.T) {
	ctx := context.Background()
	spec, err := specDigest(ctx, "..")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := shadowModels(ctx, "..")
	if err != nil {
		t.Fatal(err)
	}
	newRow := func(i int) object {
		row := object{"index": i, "spec_sha256": spec, "status": "NONE"}
		for k, pin := range pins {
			row[k] = pin
		}
		return row
	}
	path := filepath.Join(t.TempDir(), "report")
	for _, mode := range []string{"shadow", "shadows"} {
		row := newRow(0)
		report := row
		// Deliberately missing inputs. A stale pin must be caught before
		// starting verification or reading the ACL.
		paths := []string{filepath.Join(t.TempDir(), "missing")}
		if mode == "shadow" {
			paths = append(paths, "0")
		} else {
			row = newRow(1)
			report = object{"schema": "ipv4-shadows/v1", "spec_sha256": spec, "rules": []any{newRow(0), row}}
		}
		if err := checkAnalysisModels(ctx, "..", mode, report); err != nil {
			t.Fatal(mode, err)
		}
		for _, name := range shadowModules {
			key := modelKey(name)
			for _, value := range []string{"", "bad", strings.Repeat("0", 64)} {
				want := "missing or invalid proof model digest: " + name
				if value == "" {
					delete(row, key)
				} else {
					row[key] = value
					if validProofIDs(value) {
						want = "proof model changed: " + name
					}
				}
				if err := os.WriteFile(path, encodeTest(t, report), 0600); err != nil {
					t.Fatal(err)
				}
				if status, err := Recheck(ctx, "..", mode, paths, path, DefaultBudget); status != "" || err == nil || err.Error() != want {
					t.Fatal(mode, name, status, err)
				}
			}
			row[key] = pins[key]
		}
	}
}
