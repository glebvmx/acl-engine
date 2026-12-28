// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// Cancel at the same checkpoint in both runs, with buffers already live.
type cancelTraversal struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelTraversal) Err() error {
	c.checks++
	if c.checks == 3 {
		c.cancel()
	}
	return c.Context.Err()
}

func traversalContext(t *testing.T, wantErr string) context.Context {
	if wantErr != context.Canceled.Error() {
		return context.Background()
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &cancelTraversal{Context: ctx, cancel: cancel}
}

func checkStorage(t *testing.T, m traversalMeter, wantErr string, plain, tracked error) {
	t.Helper()
	for _, err := range []error{plain, tracked} {
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || err.Error() != wantErr) {
			t.Fatalf("expected error %q, got %v", wantErr, err)
		}
	}
	if m.live != 0 || m.spent <= 0 {
		t.Fatalf("storage accounting %+v", m)
	}
}

func measureDiff(t *testing.T, p policies, budget int, wantErr string) (Diff, traversalMeter) {
	t.Helper()
	var m traversalMeter
	want, err := compare(traversalContext(t, wantErr), p, budget)
	got, tracked := compareTracked(traversalContext(t, wantErr), p, budget, &m)
	checkStorage(t, m, wantErr, err, tracked)
	if !reflect.DeepEqual(want, got) || err != nil && !reflect.DeepEqual(got, Diff{}) {
		t.Fatal("changed diagnostic or partial result")
	}
	return got, m
}

func measureProposal(t *testing.T, p policies, budget int, wantErr string) (map[string]Witness, [3]string, traversalMeter) {
	t.Helper()
	var m traversalMeter
	want, trees, err := propose(traversalContext(t, wantErr), p, budget, false)
	hits, got, tracked := proposeTracked(traversalContext(t, wantErr), p, budget, false, &m)
	checkStorage(t, m, wantErr, err, tracked)
	if !reflect.DeepEqual(want, hits) || trees != got || err != nil && (hits != nil || got != [3]string{}) {
		t.Fatal("changed proposal or partial result")
	}
	return hits, got, m
}

func TestPartitionStorage(t *testing.T) {
	edge, err := parsePolicies(sample("[]", "["+top+"]", emptyGuard), false)
	if err != nil {
		t.Fatal(err)
	}
	// One protocol selection, four descendants. Each diagnostic split holds
	// one interior boundary and the interval end. Certificate cuts expire
	// before descent, and this singleton leaves only literal lower children.
	r := int(reflect.TypeFor[rule]().Size())
	diff, d := measureDiff(t, edge, MaxBudget, "")
	hits, trees, c := measureProposal(t, edge, MaxBudget, "")
	if diff.Cells != 7 || !diff.Equivalent || len(hits) != 0 || strings.Count(trees[0], "leaf") != 5 ||
		d.peak != 5*r+4*2*8 || c.peak != 5*r || c.probe != 0 {
		t.Fatalf("singleton diagnostic %+v certificate %+v trees %v", d, c, trees)
	}
	measureDiff(t, edge, d.spent, "")
	measureProposal(t, edge, c.spent, "")
	measureDiff(t, edge, d.spent-1, "budget exhausted")
	measureProposal(t, edge, c.spent-1, "budget exhausted")
	measureDiff(t, edge, MaxBudget, context.Canceled.Error())
	// The ICMP permit's lower corner is denied. Only traversal on the
	// last protocol can find the counterexample, after two complete trees.
	var late policies
	span := domain("icmp")
	lower := span
	lower[0].end = ipEnd / 2
	late[1] = []rule{
		{protocol: "icmp", bounds: lower, index: 0},
		{protocol: "icmp", bounds: span, index: 1, permit: true},
	}
	lateHits, partial, lateMeter := measureProposal(t, late, MaxBudget, "")
	lateWitness := lateHits["unauthorized"]
	if len(lateHits) != 1 || lateWitness.Protocol != "icmp" || lateWitness.Src != "128.0.0.0" ||
		lateWitness.Candidate.Index == nil || *lateWitness.Candidate.Index != 1 ||
		lateMeter.probe == 0 || lateMeter.peak == 0 || partial != [3]string{} {
		t.Fatal("late counterexample", lateHits, partial, lateMeter)
	}

	measureProposal(t, edge, MaxBudget, context.Canceled.Error())

	// With four adjacent /2s, both children split. The upper grandchild
	// holds 4 + 2 + 1 rules plus the string returned by the lower branch.
	// On the next protocol its predecessor remains live as well.
	var siblings policies
	for _, proto := range []string{"tcp", "udp"} {
		for i := uint64(0); i < 4; i++ {
			b := domain(proto)
			b[0] = interval{i * (ipEnd / 4), (i + 1) * (ipEnd / 4)}
			siblings[0] = append(siblings[0], rule{protocol: proto, bounds: b, index: len(siblings[0])})
		}
		_, result, m := measureProposal(t, siblings, MaxBudget, "")
		want := 7*r + len("(cut source 1073741823 leaf leaf)")
		if proto == "udp" {
			want += len(result[0])
		}
		if m.peak != want {
			t.Fatalf("sibling peak %d expected %d for %s %v", m.peak, want, proto, result)
		}
	}

	// A probe can end the search before any subset is allocated. With
	// matching policies the same corner is probed once. The prefix view of
	// the two identical candidate rules retains their shared backing array.
	permit := "[" + entire + "," + entire + "]"
	p, err := parsePolicies(sample("[]", permit, emptyGuard), false)
	if err != nil {
		t.Fatal(err)
	}
	hits, trees, early := measureProposal(t, p, MaxBudget, "")
	w := hits["unauthorized"]
	if len(hits) != 1 || w.Candidate.Index == nil || *w.Candidate.Index != 0 ||
		trees != [3]string{} || early.probe == 0 || early.peak != 0 {
		t.Fatalf("early counterexample %v %+v", hits, early)
	}
	p[0] = p[1][:1]
	hits, _, same := measureProposal(t, p, MaxBudget, "")
	if len(hits) != 0 || same.probe != early.probe || same.peak != 3*r {
		t.Fatalf("shared prefix %+v", same)
	}

	// Crossing cuts from TestBudgetsAndReplay exceed the independent leaf
	// limit. The diagnostic path still covers 49 x 49 TCP cells and two misses.
	var crossing policies
	for i := uint64(1); i < 49; i += 2 {
		for dim := 0; dim < 2; dim++ {
			b := domain("tcp")
			b[dim] = interval{i, i + 1}
			crossing[dim] = append(crossing[dim], rule{protocol: "tcp", bounds: b, index: len(crossing[dim])})
		}
	}
	full, _ := measureDiff(t, crossing, MaxBudget, "")
	if full.Cells != 49*49+2 {
		t.Fatal(full.Cells)
	}
	measureProposal(t, crossing, MaxBudget, "certificate leaf limit")
}

// Count result payload after traversal. Shared literals and references into
// input strings cost no new backing storage. Map control structures are excluded.
func witnessBytes(hits map[string]Witness) int {
	n := len(hits) * (slotBytes[string]() + slotBytes[Witness]())
	for _, w := range hits {
		n += len(w.Src) + len(w.Dst)
		for _, d := range []Decision{w.Previous, w.Candidate} {
			if d.Index != nil {
				n += slotBytes[int]()
			}
		}
	}
	return n
}

func TestPartitionMatrix(t *testing.T) {
	t.Log("PARTITION_ROW go,os,arch,current_rules,candidate_rules,shape,candidate,current_sha256,candidate_sha256,operator_sha256,path,budget,outcome,work,cells,leaves,peak_bytes,probe_bytes,output_bytes")
	for _, size := range []int{128, 256, 512, MaxRules} {
		for _, shape := range []string{"disjoint", "nested"} {
			fixture := edgeSet(size, shape == "nested")
			raw := func(k string) []byte {
				return append(encodeTest(t, fixture[k]), '\n')
			}
			for _, kind := range []string{"approved", "rejected"} {
				s := snapshot{current: raw("current"), candidate: raw(kind), operator: raw("operator")}
				p, err := parsePolicies(s, false)
				if err != nil {
					t.Fatal(err)
				}
				key := fmt.Sprintf("%s,%s,%s,%d,%d,%s,%s,%s,%s,%s", runtime.Version(), runtime.GOOS, runtime.GOARCH,
					len(p[0]), len(p[1]), shape, kind, digest(s.current), digest(s.candidate), digest(s.operator))
				log := func(path string, budget int, outcome string, m traversalMeter, cells, leaves, output int) {
					t.Logf("PARTITION_ROW %s,%s,%d,%s,%d,%d,%d,%d,%d,%d", key, path, budget, outcome,
						m.spent, cells, leaves, m.peak, m.probe, output)
				}
				diff, d := measureDiff(t, p, MaxBudget, "")
				const budget = 5_000_000
				hits, trees, c := measureProposal(t, p, budget, "")
				diagnostic, proposal := "no_violation", "tree"
				if kind == "rejected" {
					diagnostic, proposal = "violation", "counterexample"
					for _, findings := range []map[string]Witness{diff.Violations, hits} {
						w := findings["isolation_violation"]
						if len(findings) != 1 || w.Candidate.Index == nil || *w.Candidate.Index != 46 ||
							w.Previous.Index != nil || w.Src != "192.168.50.17" || w.Dport != 22 {
							t.Fatalf("%s unexpected witness %v", key, findings)
						}
					}
					if trees != [3]string{} {
						t.Fatal("counterexample retained a tree", key)
					}
				} else if len(diff.Violations) != 0 || len(hits) != 0 || trees[0] == "" || trees[1] == "" || trees[2] == "" {
					t.Fatal("incomplete positive result", key)
				}
				result := cap(diff.Shadowing)*slotBytes[Shadow]() + len(diff.Added) + len(diff.Removed) +
					witnessBytes(diff.Changes) + witnessBytes(diff.Violations)
				log("compare", MaxBudget, diagnostic, d, diff.Cells, 0, result)
				leaves, output := 0, witnessBytes(hits)
				for _, tree := range trees {
					leaves += strings.Count(tree, "leaf")
					output += treeBytes(tree)
				}
				log("propose", budget, proposal, c, 0, leaves, output)
			}
		}
	}
}
