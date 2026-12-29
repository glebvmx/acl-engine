// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestMeasuredChanges(t *testing.T) {
	ctx := context.Background()
	f := exampleFiles(t)
	f.Candidate = "../examples/candidate.json"
	e, err := NewEngine(ctx, f, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.measurement(ctx)
	if err != nil {
		t.Fatal(err)
	}
	late, cancel := context.WithCancel(ctx)
	cancel()
	if r, err := p.finish(late, nil, proofIDs{}); err != context.Canceled || r != nil {
		t.Fatal("late cancellation returned counts", r, err)
	}
	counts := p.report["counts"].(object)
	if counts["added"] != "4294967296" || counts["unauthorized"] != "4278190080" || counts["removed"] != "0" {
		t.Fatal(counts)
	}
	if !sameJSON(p.report["impact"], object{"same_action_new_index": "0", "violating": "4278190080", "unauthorized_and_forbidden": "0"}) {
		t.Fatal(p.report)
	}
	for _, pred := range volumePredicates {
		if !strings.Contains(p.binding, "pub size_"+pred+" : cardinality (selected "+pred+" (normalized submitted))") {
			t.Fatal("missing cardinality theorem", pred)
		}
	}
	if !testing.Short() {
		if _, err := e.Measure(ctx, ".."); err != nil {
			t.Fatal(err)
		}
		rejectProof(t, p, p.claim, strings.Replace(p.binding, "4278190080", "0", 1))
		rejectProof(t, p, strings.Replace(p.claim, "tcp = (cut", "tcp = leaf\n-- (cut", 1), p.binding)
		// Split an empty policy exactly at the last address. All eight
		// sums stay at zero, so only the invalid cut can reject it.
		empty := Engine{input: sample("[]", "[]", emptyGuard), budget: DefaultBudget}
		zero, err := empty.measurement(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := empty.Measure(ctx, ".."); err != nil {
			t.Fatal(err)
		}
		t.Run("cardinality", func(t *testing.T) {
			// Keep the checked tree and all eight computed totals intact.
			// Forge only the claimed size of the set of violating packets.
			link := strings.Replace(zero.binding, "≡ 0\nsize_violating =", "≡ 1\nsize_violating =", 1)
			rejectProof(t, zero, zero.claim, link, "size_violating")
		})
		for _, pred := range volumePredicates {
			t.Run(pred, func(t *testing.T) {
				label := "count_" + pred
				suffix := "\n" + label + " = refl"
				link := strings.Replace(zero.binding, "≡ 0"+suffix, "≡ 1"+suffix, 1)
				rejectProof(t, zero, zero.claim, link)
				log, err := os.ReadFile("../.work/proof-error.log")
				if err != nil || !strings.Contains(string(log), label) {
					t.Fatal("expected incorrect total diagnostic", label, err)
				}
			})
		}
		broken := strings.Replace(zero.claim, "tcp = leaf", "tcp = (cut source 4294967295 leaf leaf)", 1)
		rejectProof(t, zero, broken, zero.binding)
		log, err := os.ReadFile("../.work/proof-error.log")
		if err != nil || !strings.Contains(string(log), "valid_tcp") {
			t.Fatal("expected invalid cut diagnostic", err)
		}
	}
	e.budget = 1
	if r, err := e.Measure(ctx, ".."); err == nil || r != nil {
		t.Fatal("partial measurement")
	}
	// Splitting a permit preserves access but moves the winning index
	// for the upper half of the TCP source address space from 0 to 1.
	lo := strings.Replace(entire, "0.0.0.0/0", "0.0.0.0/1", 1)
	hi := strings.Replace(entire, "0.0.0.0/0", "128.0.0.0/1", 1)
	split := Engine{input: sample("["+entire+"]", "["+lo+","+hi+"]", emptyGuard), budget: DefaultBudget}
	equal, err := split.measurement(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counts = equal.report["counts"].(object)
	if counts["added"] != "0" || counts["removed"] != "0" ||
		!sameJSON(equal.report["impact"], object{"same_action_new_index": "39614081257132168796771975168", "violating": "0", "unauthorized_and_forbidden": "0"}) {
		t.Fatal(equal.report)
	}
	if !testing.Short() {
		if _, err := split.Measure(ctx, ".."); err != nil {
			t.Fatal(err)
		}
	}

	// ICMP has one canonical port pair. One TCP packet is denied by
	// the first rule and the rest of the 96-bit domain is newly open.
	f = exampleFiles(t)
	for path, value := range map[string]string{
		f.Current:   "[" + ping + "]",
		f.Candidate: "[" + top + "," + entire + "]",
		f.Operator:  `{"exceptions":[],"management":[` + ping + `],"forbidden":[` + entire + `]}`,
	} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e, err = NewEngine(ctx, f, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	p, err = e.measurement(ctx)
	if err != nil {
		t.Fatal(err)
	}
	diff, err := e.Compare(ctx)
	if err != nil || diff.Added != "79228162514264337593543950335" || diff.Removed != "18446744073709551616" {
		t.Fatal(diff, err)
	}
	want := object{"added": diff.Added, "removed": diff.Removed, "unauthorized": diff.Added, "missing_management": diff.Removed, "isolation_violation": diff.Added}
	if !sameJSON(p.report["counts"], want) {
		t.Fatal(p.report)
	}
	// The new explicit deny replaces implicit deny on one packet.
	// The other TCP packets break two invariants but count only once.
	const union = "79228162532711081667253501951"
	if !sameJSON(p.report["impact"], object{"same_action_new_index": "1", "violating": union, "unauthorized_and_forbidden": diff.Added}) {
		t.Fatal(p.report)
	}
	if !testing.Short() {
		if _, err := e.Measure(ctx, ".."); err != nil {
			t.Fatal(err)
		}
		rejectProof(t, p, p.claim, strings.Replace(p.binding, union, "0", 1))
	}
}
