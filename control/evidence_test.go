// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestEvidenceAliases(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []string{"hardlink", "workspace"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			work := filepath.Join(root, ".work")
			if err := os.Mkdir(work, 0700); err != nil {
				t.Fatal(err)
			}
			save := func(value string) string {
				t.Helper()
				id, err := saveProof(ctx, work, []byte(value))
				if err != nil || id != digest([]byte(value)) {
					t.Fatal("valid proof", id, err)
				}
				return id
			}
			ids := proofIDs{binding: save("binding"), certificate: save("certificate")}
			path := filepath.Join(work, ids.binding+".antt")
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			other := filepath.Join(root, "other")
			if kind == "hardlink" {
				if err := os.Link(path, other); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Rename(work, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, work); err != nil {
					t.Fatal(err)
				}
			}
			if id, err := saveProof(ctx, work, []byte("binding")); err == nil || id != "" {
				t.Error("reused aliased proof", id, err)
			}
			if err := evidenceOK(ctx, root, ids); err == nil {
				t.Error("accepted aliased proof")
			}
			if kind == "hardlink" {
				if err := os.Remove(other); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(work); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, work); err != nil {
					t.Fatal(err)
				}
			}
			if err := evidenceOK(ctx, root, ids); err != nil {
				t.Fatal("restored evidence", err)
			}
			save("binding")
			if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) {
				t.Fatal("proof replaced", err)
			}
		})
	}
}

func TestGrantEvidence(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	for _, mode := range []string{"exact", "counters"} {
		t.Run(mode, func(t *testing.T) {
			var g *grant
			var consume func() ([]byte, error)
			if mode == "exact" {
				a, err := VerifyLive(ctx, "..", live, DefaultBudget)
				if err != nil {
					t.Fatal(err)
				}
				g = a.g
				consume = func() ([]byte, error) { return a.Consume(ctx, live, a.Report()) }
			} else {
				a, err := VerifyLiveCounters(ctx, "..", live, 42, DefaultBudget)
				if err != nil {
					t.Fatal(err)
				}
				g = a.approval
				consume = func() ([]byte, error) {
					tx, _, err := a.Consume(ctx, live, 42, a.Report())
					return tx, err
				}
			}

			// Restore the original bytes in a private copy. Only the extra
			// link should distinguish this evidence from the checked files.
			name := ".work/" + g.ids.certificate + ".antt"
			raw, err := os.ReadFile(filepath.Join(g.root, name))
			if err != nil {
				t.Fatal(err)
			}
			g.root = damagedEvidence(t, g, name)
			path := filepath.Join(g.root, name)
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := evidenceOK(ctx, g.root, g.ids); err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(g.root, "alias")
			if err := os.Link(path, alias); err != nil {
				t.Fatal(err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "missing or invalid proof file" {
				t.Fatal("expected refusal of linked certificate", err)
			}
			if err := os.Remove(alias); err != nil {
				t.Fatal(err)
			}
			if tx, err := consume(); tx != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("grant available after failed consumption", err)
			}
		})
	}
}
