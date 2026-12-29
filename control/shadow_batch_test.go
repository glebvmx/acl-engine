// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Decode the original EDGE-IN documents independently of the engine's
// interval parser. A deny stops the scan just as a permit does.
func checkEdgeWitnesses(t *testing.T, data []byte, rows []object, expectedPartials int) {
	t.Helper()
	var rules []struct {
		Protocol     string
		Src, Dst     netip.Prefix
		Sport, Dport [2]uint16
	}
	if err := json.Unmarshal(data, &rules); err != nil || len(rules) != len(rows) {
		t.Fatal("original rules", err)
	}
	type packet struct {
		Protocol     string
		Src, Dst     netip.Addr
		Sport, Dport uint16
	}
	matches := func(i int, p packet) bool {
		r := rules[i]
		return p.Protocol == r.Protocol && r.Src.Contains(p.Src) && r.Dst.Contains(p.Dst) &&
			r.Sport[0] <= p.Sport && p.Sport <= r.Sport[1] && r.Dport[0] <= p.Dport && p.Dport <= r.Dport[1]
	}
	first := func(p packet) int {
		for i := range rules {
			if matches(i, p) {
				return i
			}
		}
		return -1
	}
	partials := 0
	for i, row := range rows {
		if row["status"] != "PARTIAL" {
			continue
		}
		partials++
		var pair struct{ Blocked, Live packet }
		if err := json.Unmarshal(encodeTest(t, row["witnesses"]), &pair); err != nil {
			t.Fatal(err)
		}
		valid := func(blocked, live packet) bool {
			earlier := first(blocked)
			return matches(i, blocked) && matches(i, live) && earlier >= 0 && earlier < i && first(live) == i
		}
		if !valid(pair.Blocked, pair.Live) || valid(pair.Live, pair.Blocked) {
			t.Fatal("wrong witness roles", i, pair)
		}
	}
	if partials != expectedPartials {
		t.Fatal("partial positions", partials)
	}
}

func TestShadowScale(t *testing.T) {
	for _, mode := range []string{"disjoint", "overlap"} {
		fixtures := edgeSet(128, mode == "overlap")
		// All but the first overlapping UDP range extend an earlier range.
		expected := 0
		if mode == "overlap" {
			expected = 126
		}
		for _, name := range []string{"current", "approved", "rejected"} {
			t.Run(mode+"-"+name, func(t *testing.T) {
				data := append(encodeTest(t, fixtures[name]), '\n')
				reference := mode == "disjoint" && name == "current"
				if reference && digest(data) != "1842f84c6865a411dd3c853588e7e560695bacddaa9298eaed7942bcc109b88b" {
					t.Fatal("changed EDGE-IN baseline", digest(data))
				}
				all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				var meter traversalMeter
				diff, err := compareTracked(ctx, all, DefaultBudget, &meter)
				if err != nil {
					t.Fatal(err)
				}
				cost := work{ctx, DefaultBudget - meter.spent}
				rows, terms, err := batchLabels(&cost, all[1])
				if err != nil || rows == nil || !sameShadowLabels(rows, len(all[1]), diff.Shadowing) {
					t.Fatal("incomplete generation", err)
				}
				checkEdgeWitnesses(t, data, rows, expected)
				// Separate reference calls never contribute to the measured
				// scan's available work or its elapsed time.
				for i, row := range rows {
					ref, err := shadowProof(ctx, data, i, DefaultBudget)
					if err != nil || !sameJSON(row, ref.report) {
						t.Fatal("single-rule reference", i, row, ref.report, err)
					}
				}
				probe := work{ctx, DefaultBudget - meter.spent}
				charges := make([]int, len(rows))
				for i, r := range all[1] {
					start := probe.left
					row, term, err := batchLabel(&probe, all[1][:i], r)
					charges[i] = start - probe.left
					if err != nil || charges[i] <= 0 || !sameJSON(row, rows[i]) || term != terms[i] {
						t.Fatal("position", i, err)
					}
				}
				if probe.left != cost.left {
					t.Fatal("inconsistent charges")
				}
				t.Log("position charges", charges)
				p, err := batchShadowProof(data, all[1], 0, terms)
				if err != nil || len(p.claim) > 4<<20 || len(p.binding) > 4<<20 {
					t.Fatal("invalid batch", err)
				}
				t.Logf("sweep=%d positions=%d generation=%d claim=%d binding=%d", meter.spent, len(rows), DefaultBudget-meter.spent-cost.left+len(rows), len(p.claim), len(p.binding))
				if testing.Short() {
					return
				}
				dir := t.TempDir()
				path, report := filepath.Join(dir, "acl"), filepath.Join(dir, "saved")
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				repeat := 1
				if reference {
					repeat = 2
				}
				for i := 0; i < repeat; i++ {
					start := time.Now()
					result, err := CheckShadows(ctx, "..", path, DefaultBudget)
					if err != nil {
						t.Fatal(err)
					}
					first := time.Since(start)
					got := result["rules"].([]object)
					if !sameShadowLabels(got, len(rows), diff.Shadowing) {
						t.Fatal("incorrect status")
					}
					checkEdgeWitnesses(t, data, got, expected)
					for j, row := range got {
						if row["binding"] == nil || row["certificate"] == nil || !sameJSON(row["witnesses"], rows[j]["witnesses"]) {
							t.Fatal("missing evidence", j)
						}
					}
					if err := os.WriteFile(report, encodeTest(t, result), 0600); err != nil {
						t.Fatal(err)
					}
					start = time.Now()
					status, err := Recheck(ctx, "..", "shadows", []string{path}, report, DefaultBudget)
					second := time.Since(start)
					if err != nil || status != "MATCH" || first > 90*time.Second || second > 90*time.Second {
						t.Fatal("recheck", status, err, first, second)
					}
					t.Logf("elapsed %s/%s scan %v recheck %v", mode, name, first, second)
					if reference && i == 0 {
						got[0]["shadow_sha256"] = strings.Repeat("0", 64)
						if err := os.WriteFile(report, encodeTest(t, result), 0600); err != nil {
							t.Fatal(err)
						}
						if status, err := Recheck(ctx, "..", "shadows", []string{path}, report, DefaultBudget); status != "" || err == nil || err.Error() != "report differs from fresh verification" {
							t.Fatal("stale row", status, err)
						}
					}
				}
			})
		}
	}
}

func TestShadowBatch(t *testing.T) {
	ctx := context.Background()
	upper := fixtureRule("tcp", "255.255.255.255/32", "0.0.0.0/0", 65535)
	upper["action"] = "deny"
	rangeRule := fixtureRule("tcp", "255.255.255.255/32", "0.0.0.0/0", 0)
	rangeRule["dport"] = []int{0, 65535}
	low := fixtureRule("tcp", "0.0.0.0/32", "0.0.0.0/0", 0)
	low["sport"] = []int{0, 0}
	high := fixtureRule("tcp", "0.0.0.0/32", "0.0.0.0/0", 0)
	high["sport"] = []int{65535, 65535}
	left, right := document([]byte(ping)).(object), document([]byte(ping)).(object)
	left["dst"] = "0.0.0.0/1"
	right["dst"] = "128.0.0.0/1"
	data := encodeTest(t, []object{upper, rangeRule, low, high, left, right})
	all, err := parsePolicies(snapshot{current: data, candidate: []byte("[]")}, true)
	if err != nil {
		t.Fatal(err)
	}
	cost := work{ctx, DefaultBudget}
	rows, terms, err := batchLabels(&cost, all[0])
	if err != nil || len(rows) != 6 {
		t.Fatal(err, rows)
	}
	for i, row := range rows {
		ref, err := shadowProof(ctx, data, i, DefaultBudget)
		if err != nil || !sameJSON(row, ref.report) {
			t.Fatal(i, row, ref.report, err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "rules")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := CheckShadows(stopped, "..", path, DefaultBudget); got != nil || err != context.Canceled {
		t.Fatal("cancel", got, err)
	}
	root := filepath.Join(dir, "checks", "proofs")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, m := range shadowModules {
		if err := os.WriteFile(filepath.Join(root, m+".antt"), []byte(m), 0600); err != nil {
			t.Fatal(err)
		}
	}
	models, err := shadowModels(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "Shadow.antt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := requireModels(ctx, dir, models, shadowModules...); err == nil {
		t.Fatal("model drift")
	}
	if testing.Short() {
		return
	}
	p, err := batchShadowProof(data, all[0], 0, terms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(ctx, "..", documents{"acl": data}); err != nil {
		t.Fatal(err)
	}
	rejectProof(t, p, strings.Replace(p.claim, list(terms), list(terms[:len(terms)-1]), 1), p.binding, "checked")
	rejectProof(t, p, strings.Replace(p.claim, terms[1], "clear", 1), p.binding, "checked")
}

// A single full shadow must not send all easy rows through the partition
// prover. In the union cases neither /25 alone contains the /24, and the
// next run must retain both /25s in the original order.
func TestMixedShadows(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"duplicate-128", "union-128", "union-131"} {
		t.Run(name, func(t *testing.T) {
			mixed := name != "duplicate-128"
			key := "current"
			if name == "union-131" {
				key = "approved"
			}
			input := edgeSet(128, mixed)[key].([]object)
			partials := 0
			if !mixed {
				input[127] = input[1]
			} else {
				for j, prefix := range []string{"203.0.113.0/25", "203.0.113.128/25", "203.0.113.0/24", "203.0.113.0/25"} {
					input[j+1] = fixtureRule("tcp", prefix, "192.0.2.30/32", 8443)
				}
				input[1]["action"] = "deny"
				partials = 122
			}
			data := append(encodeTest(t, input), '\n')
			if !mixed && digest(data) != "f0fa7312575bb19e03354aa5d547b35e208d0ec6a1b8c2f4ac157640eccdf0b2" {
				t.Fatal("changed duplicate case", digest(data))
			}
			all, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
			if err != nil {
				t.Fatal(err)
			}
			rules := all[1]
			var meter traversalMeter
			diff, err := compareTracked(ctx, all, DefaultBudget, &meter)
			if err != nil {
				t.Fatal(err)
			}
			budget := work{ctx, DefaultBudget - meter.spent}
			rows, terms, err := batchLabels(&budget, rules)
			if err != nil {
				t.Fatal(err)
			}
			for i, r := range rows {
				ref, err := shadowProof(ctx, data, i, DefaultBudget)
				if err != nil {
					t.Fatal(err)
				}
				if mixed && i == 3 {
					if r != nil || terms[i] != "" || ref.report["status"] != "FULL" {
						t.Fatal("expected union proof", i, r)
					}
					rows[i] = ref.report
				} else if !sameJSON(r, ref.report) {
					t.Fatal("single position", i, r, ref.report)
				}
			}
			if !sameShadowLabels(rows, len(input), diff.Shadowing) || mixed && terms[4] != "hidden" || !mixed && terms[127] != "hidden" {
				t.Fatal("incorrect grouping")
			}
			checkEdgeWitnesses(t, data, rows, partials)
			if testing.Short() {
				return
			}
			dir := t.TempDir()
			path, report := filepath.Join(dir, "acl"), filepath.Join(dir, "report")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			result, err := CheckShadows(ctx, "..", path, DefaultBudget)
			first := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			got := result["rules"].([]object)
			if !sameShadowLabels(got, len(input), diff.Shadowing) {
				t.Fatal("missing labels")
			}
			for i, r := range got {
				if r["certificate"] == nil || r["binding"] == nil || !sameJSON(r["witnesses"], rows[i]["witnesses"]) {
					t.Fatal("evidence", i)
				}
				same := i > 0 && r["certificate"] == got[i-1]["certificate"]
				if same != (i > 0 && !(mixed && (i == 3 || i == 4))) {
					t.Fatal("run boundary", i)
				}
			}
			checkEdgeWitnesses(t, data, got, partials)
			if err := os.WriteFile(report, encodeTest(t, result), 0600); err != nil {
				t.Fatal(err)
			}
			start = time.Now()
			status, err := Recheck(ctx, "..", "shadows", []string{path}, report, DefaultBudget)
			second := time.Since(start)
			if err != nil || status != "MATCH" || first > 90*time.Second || second > 90*time.Second {
				t.Fatal("recheck", status, err, first, second)
			}
			t.Logf("elapsed %s scan %v recheck %v", name, first, second)
		})
	}
}

func TestHiddenLabels(t *testing.T) {
	ctx := context.Background()
	deny := fixtureRule("tcp", "0.0.0.0/0", "255.255.255.255/32", 0)
	deny["action"] = "deny"
	deny["dport"] = []int{0, 65535}
	last := fixtureRule("tcp", "0.0.0.0/0", "255.255.255.255/32", 65535)
	last["sport"] = []int{65535, 65535}
	pingRule := document([]byte(ping)).(object)
	data := encodeTest(t, []object{deny, last, pingRule, pingRule})
	all, err := parsePolicies(snapshot{current: data, candidate: []byte("[]")}, true)
	if err != nil {
		t.Fatal(err)
	}
	rules := all[0]
	cost := work{ctx, DefaultBudget}
	rows, terms, err := batchLabels(&cost, rules)
	if err != nil || strings.Join(terms, ",") != "clear,hidden,clear,hidden" {
		t.Fatal(terms, err)
	}
	for i, r := range rows {
		ref, err := shadowProof(ctx, data, i, DefaultBudget)
		if err != nil || !sameJSON(ref.report, r) {
			t.Fatal("single rule", i, r, err)
		}
	}
	if testing.Short() {
		return
	}
	p, err := batchShadowProof(data, rules, 1, terms[1:3])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(ctx, "..", documents{"acl": data}); err != nil {
		t.Fatal(err)
	}
	rejectProof(t, p, strings.Replace(p.claim, list(terms[1:3]), list([]string{"hidden", "hidden"}), 1), p.binding, "checked")
	rejectProof(t, p, p.claim, strings.Replace(p.binding, "count before ≡ 1", "count before ≡ 0", 1), "position")
	rejectProof(t, p, strings.Replace(p.claim, "after = "+ruleList(rules[3:]), "after = []", 1), p.binding, "bound")
	// Moving the last labelled rule to the suffix keeps the full ACL
	// intact. The original binding must still reject the shorter run.
	short, err := batchShadowProof(data, rules, 1, terms[1:2])
	if err != nil {
		t.Fatal(err)
	}
	rejectProof(t, p, short.claim, p.binding, "length")
	p, err = batchShadowProof(data, rules, 0, terms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(ctx, "..", documents{"acl": data}); err != nil {
		t.Fatal(err)
	}
}
