// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestChainedReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	paths := []string{"../examples/current.json", "../examples/profile-rejected.json", "../examples/profile-operator.json"}
	original, err := Inspect(ctx, "..", "profile", paths, DefaultBudget)
	if err != nil || original["status"] != "FAIL" {
		t.Fatal(original, err)
	}
	baseline := encodeTest(t, original)
	report := filepath.Join(t.TempDir(), "report.json")
	paths = append(paths, report)
	for i := range 3 {
		// A replay checks newly generated terms, never a caller-supplied path.
		prior := document(baseline).(object)
		if i == 2 {
			prior["binding"] = "missing"
			prior["certificate"] = "missing"
		}
		if err := os.WriteFile(report, encodeTest(t, prior), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := Inspect(ctx, "..", "replay", paths, DefaultBudget)
		if err != nil || !sameJSON(got, original) {
			t.Fatal("replay changed result", got, err)
		}
		baseline = encodeTest(t, got)
	}
	if err := os.WriteFile(report, baseline, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := Inspect(ctx, "..", "replay", paths, 1); err == nil || got != nil {
		t.Fatal("budget", got)
	}
}
