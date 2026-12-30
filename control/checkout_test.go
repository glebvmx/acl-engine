// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLiveCheckoutRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	control, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(control, link); err != nil {
		t.Fatal(err)
	}
	// The physical parent is the checked repository. Lexical cleaning
	// would put the inputs and proof workspace in the empty directory.
	root := link + "/.."
	a, err := VerifyLive(ctx, root, live, DefaultBudget)
	if err != nil {
		t.Fatal("verification through checkout link", err)
	}
	report := filepath.Join(dir, "report")
	if err := os.WriteFile(report, a.Report(), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := RecheckLive(ctx, root, live, 0, report, DefaultBudget); err != nil || got != "PASS" {
		t.Fatal("recheck through checkout link", got, err)
	}
	if tx, err := a.Consume(ctx, live, a.Report()); err != nil || len(tx) == 0 {
		t.Fatal("unchanged checkout", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".work")); !os.IsNotExist(err) {
		t.Fatal("unexpected lexical workspace", err)
	}
}

func TestLiveCheckoutRetarget(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	original, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		namespace uint64
	}{
		{"exact", 0},
		{"counters", 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link := filepath.Join(t.TempDir(), "checkout")
			if err := os.Symlink(original, link); err != nil {
				t.Fatal(err)
			}
			g, err := verifyLive(ctx, link, live, DefaultBudget, tc.namespace)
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

			// Restore the copied bytes before changing the link. The two
			// directories then differ in identity alone. No build uses the copy.
			name := ".bazelrc"
			data, err := os.ReadFile(filepath.Join(original, name))
			if err != nil {
				t.Fatal(err)
			}
			other := damagedEvidence(t, g, name)
			if err := os.WriteFile(filepath.Join(other, name), data, 0600); err != nil {
				t.Fatal(err)
			}
			pointAt := func(path string) {
				t.Helper()
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(path, link); err != nil {
					t.Fatal(err)
				}
			}
			pointAt(other)
			if err := confirmLiveReport(ctx, link, live, tc.namespace, document(g.report).(object)); err != nil {
				t.Fatal("changed report inputs", err)
			}
			if err := evidenceOK(ctx, link, g.ids); err != nil {
				t.Fatal("changed proof evidence", err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "live checkout changed" {
				t.Fatal("expected refusal of replacement checkout", err)
			}
			pointAt(original)
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("grant available after checkout change", err)
			}
		})
	}
}

// A directory replacement leaves both path strings unchanged. Keep the old
// directory around so its identity cannot be reused for the replacement.
func TestLiveCheckoutReplacement(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "current")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := resolveLiveCheckout(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root, filepath.Join(parent, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.check(); err == nil || err.Error() != "live checkout changed" {
		t.Fatal("accepted a replacement directory", err)
	}
}
