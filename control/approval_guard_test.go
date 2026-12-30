// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Only the private checkout changes. No command runs from that checkout.
func TestApprovalInputs(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	for _, tc := range []struct {
		name, path string
		namespace  uint64
	}{
		{"bazel", ".bazelrc", 0},
		{"go", "control/go.mod", 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := verifyLive(ctx, "..", live, DefaultBudget, tc.namespace)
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

			// Include both files in the copy even if a regression removes
			// them from the report. Keep the actual grant and report unchanged.
			files := document(g.report).(object)
			pins := files["components"].(object)["model_sha256"].(object)
			var original []byte
			for _, path := range []string{".bazelrc", "control/go.mod"} {
				data, err := os.ReadFile(filepath.Join(g.root, path))
				if err != nil {
					t.Fatal(err)
				}
				if path == tc.path {
					original = data
				}
				if pins[path] != digest(data) {
					t.Error("missing or incorrect input digest", path)
					pins[path] = digest(data)
				}
			}
			g.root = damagedReportEvidence(t, g.root, encodeTest(t, files), g.ids, tc.path)
			report := document(g.report).(object)
			if err := confirmLiveReport(ctx, g.root, live, tc.namespace, report); err == nil || err.Error() != "backend components differ from report" {
				t.Error("expected stale preflight", tc.path, err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "stale approval" {
				t.Error("expected stale approval", tc.path, err)
			}
			if err := os.WriteFile(filepath.Join(g.root, tc.path), original, 0600); err != nil {
				t.Fatal(err)
			}
			if err := confirmLiveReport(ctx, g.root, live, tc.namespace, report); err != nil {
				t.Fatal("restored checkout", err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("reused stale grant", err)
			}
		})
	}
}
