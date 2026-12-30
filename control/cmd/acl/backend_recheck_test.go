// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

func TestRecheckLiveCLI(t *testing.T) {
	base := "../../../examples/"
	files := []string{base + "current.json", base + "approved.json", base + "operator.json", base + "backend-running.json"}
	for _, flags := range [][]string{
		{}, {"-generation", "0"}, {"-generation", "7", "-namespace", "0"},
		{"-generation", "7", "-namespace", "-1"}, {"-generation", "7", "-generation", "8"},
		{"-generation", "7", "-namespace", "1", "-namespace", "1"},
	} {
		args := append(append([]string{"recheck"}, flags...), "backend")
		got := command(t, 2, append(append(args, files...), "unused")...)
		if len(got) != 2 || !bytes.HasPrefix([]byte(got["reason"].(string)), []byte("usage:")) {
			t.Fatal("invalid backend recheck flags", flags, got)
		}
	}
	command(t, 2, "recheck", "-generation", "7", "backend", "missing", "paths")
	command(t, 2, append([]string{"backend", "-generation", "8", "-namespace", "19"}, files...)...)
	command(t, 2, "recheck", "-namespace", "1", "verify", "a", "b", "c", "report")
	command(t, 2, "recheck", "-generation", "7", "verify", "a", "b", "c", "report")
	if testing.Short() {
		return
	}
	for _, candidate := range []string{"approved", "candidate"} {
		files[1] = base + candidate + ".json"
		code, status := 0, "PASS"
		if candidate == "candidate" {
			code, status = 1, "FAIL"
		}
		generation := []string{"010", "0x8"}[code]
		// Backend keeps the last supplied generation. Recheck requires
		// a single, independently supplied value for the saved report.
		first := command(t, code, append([]string{"backend", "-generation", "7", "-generation", generation}, files...)...)
		if first["snapshot"].(record)["generation"] != float64(8) {
			t.Fatal("inconsistent generation", generation)
		}
		exact := tempJSON(t, encode(t, first))
		live := acl.LiveFiles{Files: acl.Files{Current: files[0], Candidate: files[1], Operator: files[2]}, Running: files[3], Generation: 8}
		a, err := acl.VerifyLiveCounters(context.Background(), "../../..", live, 19, acl.DefaultBudget)
		raw := a.Report()
		if code == 1 {
			var r *acl.Rejection
			if !errors.As(err, &r) || r.Code != 1 || raw != nil {
				t.Fatal("expected live rejection", err)
			}
			raw = r.Report
		} else if err != nil {
			t.Fatal(err)
		}
		counters := tempJSON(t, raw)
		recheck := func(want int, path string, flags ...string) {
			t.Helper()
			args := append(append([]string{"recheck", "-generation", generation}, flags...), "backend")
			got := command(t, want, append(append(args, files...), path)...)
			if want == 2 {
				if len(got) != 2 || got["reason"] == nil {
					t.Fatal("unexpected evidence on UNKNOWN", got)
				}
			} else if len(got) != 3 || got["kind"] != "recheck" || got["model"] != "backend" || got["status"] != status {
				t.Fatal("expected only the reproduced status", got)
			}
		}
		recheck(code, exact)
		recheck(code, counters, "-namespace", "19")
		recheck(2, counters)
		recheck(2, exact, "-namespace", "19")
		recheck(2, counters, "-namespace", "20")
		recheck(2, exact, "-budget", "1")
		// A forged PASS on a real violation must not leak a raw FAIL report.
		if code == 1 {
			first["status"] = "PASS"
			recheck(2, tempJSON(t, encode(t, first)))
		}
		// Exercise all four operands, both comparison modes and both
		// outcomes without rebuilding every combination of the three.
		t.Run("drift-"+status, func(t *testing.T) {
			if code == 0 {
				checkLiveDrift(t, files, exact, false, 3, 4)
				checkLiveDrift(t, files, counters, true, 0)
			} else {
				checkLiveDrift(t, files, exact, false, 2)
				checkLiveDrift(t, files, counters, true, 1, 4)
			}
		})
	}
}

func checkLiveDrift(t *testing.T, files []string, report string, counters bool, positions ...int) {
	t.Helper()
	lock, err := os.Open("../../../.work/verify.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	flags := []string{"recheck", "-root", "../../..", "-generation", "8"}
	if counters {
		flags = append(flags, "-namespace", "19")
	}
	for _, i := range positions {
		paths := append([]string(nil), files...)
		paths = append(paths, report)
		raw, err := os.ReadFile(paths[i])
		if err != nil {
			t.Fatal(err)
		}
		paths[i] = tempJSON(t, raw)
		ctx := &editDuringProof{Context: context.Background(), lock: lock, edit: func() {
			if err := os.WriteFile(paths[i], append(raw, ' '), 0600); err != nil {
				t.Error(err)
			}
		}}
		args := append(append(flags, "backend"), paths...)
		var out bytes.Buffer
		var got record
		reason := "backend snapshot differs from report"
		if i == 4 {
			reason = "report changed during recheck"
		}
		if run(ctx, args, &out) != 2 || json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 2 ||
			got["status"] != "UNKNOWN" || got["reason"] != reason {
			t.Fatal("live recheck drift", counters, i, out.String())
		}
	}
}
