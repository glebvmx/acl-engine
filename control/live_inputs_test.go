// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLiveRecheckInputs(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	for _, tc := range []struct {
		mode, path string
		namespace  uint64
	}{
		{"exact", "control/recheck.go", 0},
		{"counters", "control/live_recheck.go", 42},
		{"shadow-exact", "specs/Shadow.antt", 0},
		{"shadow-counters", "specs/Shadow.antt", 42},
		{"mixed", "specs/Mixed.antt", 0},
		{"measure", "specs/Measure.antt", 42},
		{"profile-measure", "checks/proofs/ProfileMeasure.antt", 0},
		{"profile-counts", "control/profile_measure.go", 42},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			g, err := verifyLive(ctx, "..", live, DefaultBudget, tc.namespace)
			if err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(filepath.Join(g.root, tc.path))
			if err != nil {
				t.Fatal(err)
			}
			// The copy helper needs the file even when the original report
			// omits it. Never edit the report bytes or shared checkout.
			files := document(g.report).(object)
			pins := files["components"].(object)["model_sha256"].(object)
			if pins[tc.path] != digest(original) {
				t.Error("missing or incorrect recheck digest")
				pins[tc.path] = digest(original)
			}
			root := damagedReportEvidence(t, g.root, encodeTest(t, files), g.ids, tc.path)
			report := document(g.report).(object)
			if err := confirmLiveReport(ctx, root, live, tc.namespace, report); err == nil || err.Error() != "backend components differ from report" {
				t.Error("expected stale preflight", err)
			}
			// Simulate an in-place edit without executing any private files.
			// Keep both directory identity checks valid for this private copy.
			g.liveCheckout, err = resolveLiveCheckout(root)
			if err != nil {
				t.Fatal(err)
			}
			consume := func() ([]byte, error) {
				if tc.namespace == 0 {
					return (LiveApproval{g}).Consume(ctx, live, g.report)
				}
				tx, _, err := (CounterApproval{g}).Consume(ctx, live, tc.namespace, g.report)
				return tx, err
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "stale approval" {
				t.Error("expected stale approval", err)
			}
			if err := os.WriteFile(filepath.Join(root, tc.path), original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := confirmLiveReport(ctx, root, live, tc.namespace, report); err != nil {
				t.Fatal("restored preflight", err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("stale grant survived", err)
			}
		})
	}

	// A saved rejection lacking a component digest must fail before opening any
	// operand. Only the trusted original checkout is used for public rechecks.
	live.Candidate = "../examples/candidate.json"
	a, err := VerifyLive(ctx, "..", live, DefaultBudget)
	var rejected *Rejection
	if !errors.As(err, &rejected) || rejected.Code != 1 || a.g != nil {
		t.Fatal("expected checked rejection", err)
	}
	dir := t.TempDir()
	live.Current = filepath.Join(dir, "missing")
	path := filepath.Join(dir, "report")
	doc := document(rejected.Report).(object)
	proof := doc["proof_sha256"].(object)
	ids := proofIDs{binding: proof["binding"].(string), certificate: proof["certificate"].(string)}
	root := damagedReportEvidence(t, "..", rejected.Report, ids, "specs/Shadow.antt")
	if err := confirmLiveReport(ctx, root, live, 0, doc); err == nil || err.Error() != "backend components differ from report" {
		t.Error("expected rejection before opening missing input", err)
	}
	for _, key := range []string{"control/recheck.go", "control/live_recheck.go", "specs/Shadow.antt", "specs/Mixed.antt", "specs/Measure.antt", "checks/proofs/ProfileMeasure.antt", "control/profile_measure.go"} {
		doc := document(rejected.Report).(object)
		pins := doc["components"].(object)["model_sha256"].(object)
		delete(pins, key)
		if err := os.WriteFile(path, encodeTest(t, doc), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := RecheckLive(ctx, "..", live, 0, path, DefaultBudget); got != "" || err == nil || err.Error() != "backend components differ from report" {
			t.Error("expected rejection preflight", key, got, err)
		}
	}
}
