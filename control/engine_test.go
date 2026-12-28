// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestEngineSnapshot(t *testing.T) {
	ctx := context.Background()
	f := exampleFiles(t)
	engine, err := NewEngine(ctx, f, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	before, err := engine.Compare(ctx)
	if err != nil || len(before.Violations) != 0 || before.Equivalent {
		t.Fatal(before, err)
	}
	changed, err := os.ReadFile("../examples/candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f.Candidate, changed, 0600); err != nil {
		t.Fatal(err)
	}
	next, err := NewEngine(ctx, f, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	expanded, err := next.Compare(ctx)
	if err != nil || expanded.Violations["unauthorized"].Protocol != "tcp" {
		t.Fatal(expanded, err)
	}
	// Caller-owned results and later file edits cannot affect the proof.
	delete(expanded.Violations, "unauthorized")
	for _, path := range []string{f.Operator, f.Current, f.Candidate} {
		if err = os.WriteFile(path, []byte("[]"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	again, err := engine.Compare(ctx)
	if err != nil || !reflect.DeepEqual(before, again) {
		t.Fatal("snapshot drift", err)
	}
	if testing.Short() {
		t.Log("snapshot checked without the local proof toolchain")
		return
	}
	approval, err := engine.Verify(ctx, "..")
	if err != nil {
		t.Fatal(err)
	}
	if tx, err := approval.Transaction(f); err == nil || tx != nil {
		t.Fatal("stale snapshot released a transaction")
	}
	refused, err := next.Verify(ctx, "..")
	var r *Rejection
	var report struct{ Violations map[string]Witness }
	if !errors.As(err, &r) || r.Code != 1 || json.Unmarshal(r.Report, &report) != nil || report.Violations["unauthorized"].Dport != 443 {
		t.Fatal("missing checked counterexample", err)
	}
	if tx, err := refused.Transaction(f); err == nil || tx != nil {
		t.Fatal("failure released a transaction")
	}
}

func TestEngineBoundary(t *testing.T) {
	ctx := context.Background()
	f := exampleFiles(t)
	for _, budget := range []int{0, -1, MaxBudget + 1} {
		if _, err := NewEngine(ctx, f, budget); err == nil {
			t.Fatal("invalid budget", budget)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewEngine(cancelled, f, DefaultBudget); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	small, err := NewEngine(ctx, f, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Engine{{}, small} {
		if d, err := e.Compare(ctx); err == nil || !reflect.DeepEqual(d, Diff{}) {
			t.Fatal("partial diff", d, err)
		}
		if a, err := e.Verify(ctx, ".."); err == nil || !reflect.DeepEqual(a, Approval{}) {
			t.Fatal("unexpected approval", err)
		}
	}
	ok, err := NewEngine(ctx, f, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ok.Compare(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := ok.Verify(cancelled, ".."); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := os.Remove(f.Operator); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEngine(ctx, f, DefaultBudget); err == nil {
		t.Fatal("missing constraints accepted")
	}
}
