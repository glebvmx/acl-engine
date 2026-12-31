// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"math/big"
	"reflect"
	"testing"
)

// Keep the original protocol filter as a differential reference. It includes
// every cut, even after a rule that matches the entire protocol.
func unprunedDiff(ctx context.Context, all policies, budget int) (Diff, error) {
	return sweepCells(ctx, all, budget, nil, nil, func(p policies, proto string) policies {
		return p.selectRules(func(r *rule) bool { return r.protocol == proto })
	})
}

func checkDiffBudget(t *testing.T, all policies, exact int, want Diff) {
	t.Helper()
	ctx := context.Background()
	for _, budget := range []int{exact, DefaultBudget} {
		got, err := compare(ctx, all, budget)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("diagnostic mismatch", budget, err, got, want)
		}
	}
	measureDiff(t, all, exact-1, "budget exhausted")
	measureDiff(t, all, exact, context.Canceled.Error())
}

// Each list has a different hidden cut. All three violations and both
// directions of access change occur, with interleaved protocol indices.
func TestDiffFivePrefixes(t *testing.T) {
	var all policies
	for i := range all {
		for half := 0; half < 2; half++ {
			for _, proto := range protocols {
				b := domain(proto)
				b[0] = interval{uint64(half) << 31, uint64(half+1) << 31}
				permit := [5]bool{half == 0, half == 1, false, true, true}
				all[i] = append(all[i], rule{proto, len(all[i]), permit[i], b})
			}
		}
		for _, proto := range protocols {
			b := domain(proto)
			b[1] = interval{uint64(i), uint64(i + 1)}
			all[i] = append(all[i], rule{proto, len(all[i]), true, b})
		}
	}
	ctx := context.Background()
	ref, err := unprunedDiff(ctx, all, DefaultBudget)
	if err != nil || ref.Cells != 36 || len(ref.Changes) != 2 || len(ref.Violations) != 3 {
		t.Fatal(err, ref)
	}
	ref.Cells = 6
	got, err := compare(ctx, all, DefaultBudget)
	if err != nil || !reflect.DeepEqual(got, ref) {
		t.Fatal(err, got, ref)
	}

	// Remove the upper half from just one list. A permit at the final
	// address and port must still be visible there, even in an operator ACL.
	for i := range all {
		p := all
		p[i] = append([]rule(nil), all[i]...)
		p[i][3].bounds[0].end = 3 << 30
		end := domain("tcp")
		for axis := range end {
			end[axis].lo = end[axis].end - 1
		}
		p[i][6].bounds = end
		ref, err := unprunedDiff(ctx, p, DefaultBudget)
		if err != nil {
			t.Fatal(err)
		}
		got, err := compare(ctx, p, DefaultBudget)
		active := visibleRules(p, "tcp")
		if err != nil || got.Cells >= ref.Cells || len(active[i]) != 3 {
			t.Fatal(names[i], err, got.Cells, ref.Cells)
		}
		last := active.classify("tcp", end.corner())[i]
		if last == nil || last.index != 6 || !last.permit || *last != p[i][6] {
			t.Fatal(names[i], "wrong final packet winner", last)
		}
		ref.Cells = got.Cells
		if !reflect.DeepEqual(got, ref) {
			t.Fatal(names[i], got, ref)
		}
	}
}

func TestEngineDiffVolume(t *testing.T) {
	for _, dim := range []int{3, 4} {
		data := encodeTest(t, volumeInput(dim))
		engine := Engine{input: sample("[]", string(data), emptyGuard), budget: DefaultBudget}
		got, err := engine.Compare(context.Background())
		want := new(big.Int).Lsh(big.NewInt((1<<dim)-1), uint(96-dim))
		if err != nil || got.Equivalent || got.Added != want.String() || got.Removed != "0" ||
			got.Cells != 1<<dim+3 || len(got.Shadowing) != 129-(1<<dim) || len(got.Violations) != 1 {
			t.Fatal(dim, err, got)
		}
		w := got.Changes["added"]
		if w.Candidate.Index == nil || *w.Candidate.Index != 1 || w.Previous.Index != nil ||
			!reflect.DeepEqual(w, got.Violations["unauthorized"]) {
			t.Fatal(dim, w, got.Violations)
		}
		// The final rule is unreachable but must still pass validation.
		bad := volumeInput(dim)
		bad[127]["sport"] = []int{65535, 0}
		engine.input.candidate = encodeTest(t, bad)
		if d, err := engine.Compare(context.Background()); err == nil || !reflect.DeepEqual(d, Diff{}) {
			t.Fatal("invalid suffix accepted", d, err)
		}
	}
}
