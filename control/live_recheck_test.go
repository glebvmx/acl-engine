// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestRecheckLive(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	live := LiveFiles{exampleFiles(t), dir + "/running", ^uint64(0)}
	listing, err := os.ReadFile("../examples/backend-running.json")
	if err != nil {
		t.Fatal(err)
	}
	// The backend listing can exceed the 1 MiB analytical input limit.
	listing = append(listing, bytes.Repeat([]byte{' '}, (4<<20)-len(listing))...)
	if err := os.WriteFile(live.Running, listing, 0600); err != nil {
		t.Fatal(err)
	}
	path := dir + "/report"
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{`null`, `{"status":"PASS","status":"FAIL"}`, `{"status":"UNKNOWN"}`, `{"status":"PASS"}{}`} {
		write([]byte(invalid))
		if got, err := RecheckLive(ctx, "..", live, 0, path, DefaultBudget); err == nil || got != "" {
			t.Fatal("malformed backend report", invalid, got, err)
		}
	}
	if testing.Short() {
		return
	}
	a, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	write(a.Report())
	if got, err := RecheckLive(ctx, "..", live, 0, path, DefaultBudget); err != nil || got != "PASS" {
		t.Fatal("4 MiB listing or uint64 generation", got, err)
	}
	if err := os.WriteFile(live.Running, append(listing, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := RecheckLive(ctx, "..", live, 0, path, DefaultBudget); err == nil || got != "" || err.Error() != "verifier file exceeds size limit" {
		t.Fatal("oversized listing", got, err)
	}
}

// Each live traffic fixture supplies both a genuine rejection and an approval
// from its private namespace. Change a single input or report field at a time.
func checkLiveReplay(t *testing.T, ctx context.Context, live LiveFiles, namespace uint64, report []byte, want string) string {
	t.Helper()
	dir := t.TempDir()
	path := dir + "/report"
	save := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	save(report)
	if got, err := RecheckLive(ctx, "..", live, namespace, path, DefaultBudget); err != nil || got != want {
		t.Fatal("backend recheck", want, got, err)
	}
	reject := func(label string, files LiveFiles, ns uint64, budget int) {
		t.Helper()
		if got, err := RecheckLive(ctx, "..", files, ns, path, budget); err == nil || got != "" {
			t.Fatal("accepted", want, label, got, err)
		}
	}
	reject("insufficient budget", live, namespace, 1)
	stale := live
	stale.Generation++
	reject("generation", stale, namespace, DefaultBudget)
	reject("namespace", live, namespace+1, DefaultBudget)
	if namespace != 0 {
		reject("missing namespace", live, 0, DefaultBudget)
	}
	for _, p := range []*string{&live.Current, &live.Candidate, &live.Operator, &live.Running} {
		original := *p
		data, err := os.ReadFile(original)
		if err != nil {
			t.Fatal(err)
		}
		*p = dir + "/different"
		if err := os.WriteFile(*p, append(data, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		reject(original, live, namespace, DefaultBudget)
		*p = original
	}
	alter := func(label string, edit func(object)) {
		t.Helper()
		m := document(report).(object)
		edit(m)
		save(encodeTest(t, m))
		if got, err := RecheckLive(ctx, "..", live, namespace, path, DefaultBudget); got != "" ||
			err == nil || err.Error() != "report differs from fresh backend verification" {
			t.Fatal("expected mismatching", want, label, got, err)
		}
	}
	alter("proof", func(m object) {
		proof := m["proof_sha256"].(object)
		proof["binding"] = proof["certificate"]
	})
	// A stale pin or invalid mode must fail before the missing operand is
	// opened. A late comparison alone would hide this distinction.
	early := func(label, reason string, edit func(object)) {
		t.Helper()
		m := document(report).(object)
		edit(m)
		save(encodeTest(t, m))
		missing := live
		missing.Current = dir + "/absent"
		if got, err := RecheckLive(ctx, "..", missing, namespace, path, DefaultBudget); got != "" ||
			err == nil || err.Error() != reason {
			t.Fatal("expected preflight rejection", want, label, got, err)
		}
	}
	early("model", "backend components differ from report", func(m object) {
		delete(m["components"].(object)["model_sha256"].(object), "specs/Lib.antt")
	})
	early("compiler", "backend components differ from report", func(m object) {
		m["components"].(object)["compiler_sha256"] = digest(nil)
	})
	early("proof", "invalid backend proof digests", func(m object) {
		delete(m["proof_sha256"].(object), "certificate")
	})
	early("schema", "unexpected backend schema, status or comparison", func(m object) {
		m["schema"] = "unknown"
	})
	early("comparison", "unexpected backend schema, status or comparison", func(m object) {
		m["comparison"] = "monotone-counters/v1"
		if namespace != 0 {
			m["comparison"] = "exact/v1"
		}
	})
	if want == "PASS" {
		alter("transaction", func(m object) { m["transaction_sha256"] = digest(nil) })
	} else {
		for _, name := range []string{"Spec", "Coverage", "Input", "PacketSets"} {
			early(name, "backend rejection model differs: "+name, func(m object) {
				m[modelKey(name)] = digest(nil)
			})
		}
		alter("witness", func(m object) { delete(m["violations"].(object), "unauthorized") })
	}
	save(report)
	return path
}

func checkSavedLiveReport(t *testing.T, ctx context.Context, dir string, obs recoveryObservation) {
	t.Helper()
	live := LiveFiles{Files{dir + "/current", dir + "/candidate", dir + "/operator"}, dir + "/verified", obs.Generation}
	path := dir + "/report"
	if got, err := RecheckLive(ctx, "..", live, obs.Live.Namespace, path, DefaultBudget); err != nil || got != "PASS" {
		t.Fatal("cannot reproduce historical approval", got, err)
	}
	live.Running = dir + "/previous"
	if got, err := RecheckLive(ctx, "..", live, obs.Live.Namespace, path, DefaultBudget); err == nil || got != "" {
		t.Fatal("substituted refreshed recovery listing", got, err)
	}
}
