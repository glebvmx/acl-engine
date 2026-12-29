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
func checkEdgeWitnesses(t *testing.T, data []byte, rows []object, overlap bool) {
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
	// With overlap, all but the first of the 127 UDP ranges extend
	// the previous range by one port. The extra DNS rule is disjoint.
	if overlap && partials != 126 || !overlap && partials != 0 {
		t.Fatal("partial positions", partials)
	}
}

func TestShadowScale(t *testing.T) {
	for _, mode := range []string{"disjoint", "overlap"} {
		fixtures := edgeSet(128, mode == "overlap")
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
				checkEdgeWitnesses(t, data, rows, mode == "overlap")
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
				p, err := batchShadowProof(data, all[1], terms)
				if err != nil || len(p.claim) > 4<<20 || len(p.binding) > 4<<20 {
					t.Fatal("invalid batch", err)
				}
				t.Logf("sweep=%d positions=%d generation=%d claim=%d binding=%d", meter.spent, len(rows), DefaultBudget-meter.spent-cost.left, len(p.claim), len(p.binding))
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
					checkEdgeWitnesses(t, data, got, mode == "overlap")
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
	p, err := batchShadowProof(data, all[0], terms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.check(ctx, "..", documents{"acl": data}); err != nil {
		t.Fatal(err)
	}
	rejectProof(t, p, strings.Replace(p.claim, list(terms), list(terms[:len(terms)-1]), 1), p.binding, "checked")
	rejectProof(t, p, strings.Replace(p.claim, terms[1], "clear", 1), p.binding, "checked")
}
