// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestConsumeInputDrift(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	for _, name := range []string{"exact-current", "exact-candidate", "counters-operator", "counters-running"} {
		t.Run(name, func(t *testing.T) {
			read := func(path string) []byte {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			live := LiveFiles{exampleFiles(t), filepath.Join(t.TempDir(), "running"), 7}
			listing := read("../examples/backend-running.json")
			write(live.Running, listing)
			path := map[string]string{
				"exact-current": live.Current, "exact-candidate": live.Candidate,
				"counters-operator": live.Operator, "counters-running": live.Running,
			}[name]
			var consume func(context.Context) ([]byte, error)
			var audit, want CounterAudit
			if path == live.Operator || path == live.Running {
				a, err := VerifyLiveCounters(ctx, "..", live, 42, DefaultBudget)
				if err != nil {
					t.Fatal(err)
				}
				fresh := bytes.Replace(listing, []byte(`"packets": 0`), []byte(`"packets": 1`), 1)
				write(live.Running, fresh)
				want = CounterAudit{digest(listing), digest(fresh)}
				consume = func(c context.Context) ([]byte, error) {
					tx, got, err := a.Consume(c, live, 42, a.Report())
					audit = got
					return tx, err
				}
			} else {
				a, err := VerifyLive(ctx, "..", live, DefaultBudget)
				if err != nil {
					t.Fatal(err)
				}
				consume = func(c context.Context) ([]byte, error) { return a.Consume(c, live, a.Report()) }
			}
			before := read(path)
			after := append(bytes.Clone(before), ' ')
			if path == live.Candidate {
				after = read("../examples/candidate.json")
			} else if path == live.Running {
				after = bytes.Replace(before, []byte(`"packets": 1`), []byte(`"packets": 2`), 1)
			}
			// Count checks in one capture, then change a private operand on
			// the first subsequent component read. No timed writer or sleeps.
			checks := 0
			hook := proofPublishContext{ctx, func() { checks++ }}
			if _, _, _, err := live.capture(hook); err != nil {
				t.Fatal(err)
			}
			hook.check = func() {
				checks--
				if checks == -1 {
					write(path, after)
				}
			}
			tx, err := consume(hook)
			if bytes.Equal(before, after) || !bytes.Equal(read(path), after) {
				t.Fatal("missing consumption-time mutation")
			}
			if audit != want {
				t.Fatal("audit lost the original refresh")
			}
			if tx != nil || err == nil || err.Error() != "stale approval" {
				t.Fatal("released a transaction or missed stale inputs", err)
			}
			write(path, before)
			if tx, err = consume(ctx); tx != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("stale attempt did not spend the grant", err)
			}
		})
	}
}
