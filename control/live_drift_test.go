// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// buildProof requests a deadline after the proof inputs have been prepared.
// Change a private operand synchronously, without a concurrent writer or a
// hook in the verifier.
type liveProofContext struct {
	context.Context
	once   sync.Once
	change func()
}

func (c *liveProofContext) Deadline() (time.Time, bool) {
	c.once.Do(c.change)
	return c.Context.Deadline()
}

func TestLiveProofDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	for _, tc := range []struct {
		name     string
		counters bool
		reject   bool
	}{
		{"exact-current", false, true},
		{"exact-candidate", false, false},
		{"counters-operator", true, true},
		{"counters-running", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			live := LiveFiles{exampleFiles(t), filepath.Join(t.TempDir(), "running"), 7}
			write(live.Running, read("../examples/backend-running.json"))
			denied := read("../examples/candidate.json")
			if tc.reject {
				write(live.Candidate, denied)
			}
			path := live.Current
			switch tc.name {
			case "exact-candidate":
				path = live.Candidate
			case "counters-operator":
				path = live.Operator
			case "counters-running":
				path = live.Running
			}
			before := read(path)
			after := append(bytes.Clone(before), ' ')
			if path == live.Candidate {
				after = denied
			} else if path == live.Running {
				after = bytes.Replace(before, []byte(`"packets": 0`), []byte(`"packets": 1`), 1)
			}
			ctx := &liveProofContext{Context: context.Background(), change: func() { write(path, after) }}
			var a LiveApproval
			var b CounterApproval
			var err error
			if tc.counters {
				b, err = VerifyLiveCounters(ctx, "..", live, 42, DefaultBudget)
			} else {
				a, err = VerifyLive(ctx, "..", live, DefaultBudget)
			}
			if bytes.Equal(before, after) || !bytes.Equal(read(path), after) {
				t.Fatal("missing proof-time mutation")
			}
			var r *Rejection
			want := object{"status": "UNKNOWN", "reason": "live inputs changed during verification"}
			if a.g != nil || b.approval != nil || !errors.As(err, &r) || r.Code != 2 || !sameJSON(document(r.Report), want) {
				t.Fatal("expected UNKNOWN without approval or witness", err)
			}
		})
	}
}
