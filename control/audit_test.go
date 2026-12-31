// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A rejected pin must fail before any operand is opened or a proof lock
// is acquired. The report is the only input available to Recheck here.
func TestModelPreflight(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"verify", "measure", "profile-measure", "profile", "execution", "tracking", "translation", "routing", "forwarding"} {
		modules := append([]string{"Spec", "Coverage"}, analysisDeps[mode]...)
		r := object{"status": "PASS"}
		switch mode {
		case "verify":
			r["schema"] = proofSchema
			modules = append(modules, "Input", "PacketSets")
		case "profile-measure":
			r = object{"schema": profileVolumes}
		case "measure":
			r = object{"schema": "ipv4-volumes/v1"}
		}
		key := func(name string) string {
			if name == "PacketSets" {
				return "packet_sets_sha256"
			}
			return modelKey(name)
		}
		for _, name := range modules {
			data, err := os.ReadFile(modelPath("..", name))
			if err != nil {
				t.Fatal(err)
			}
			r[key(name)] = digest(data)
		}
		if err := checkAnalysisModels(ctx, "..", mode, r); err != nil {
			t.Fatal(mode, err)
		}
		path := filepath.Join(t.TempDir(), "report")
		for _, name := range modules {
			field := key(name)
			old := r[field]
			for _, missing := range []bool{false, true} {
				want := "proof model changed: " + name
				r[field] = digest([]byte("stale"))
				if missing {
					delete(r, field)
					want = "missing or invalid proof model digest: " + name
				}
				if err := os.WriteFile(path, encodeTest(t, r), 0600); err != nil {
					t.Fatal(err)
				}
				if status, err := Recheck(ctx, "..", mode, nil, path, DefaultBudget); status != "" || err == nil || err.Error() != want {
					t.Fatalf("%s %s expected %q, got %q %v", mode, field, want, status, err)
				}
			}
			r[field] = old
		}
	}
}

// The same packet belongs to E, M and F. There is no acceptable decision:
// an exception cannot override isolation and a denial loses management.
func TestConflictingObligations(t *testing.T) {
	ctx := context.Background()
	f := exampleFiles(t)
	paths := []string{f.Current, f.Candidate, f.Operator}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	rule := strings.Replace(top, "deny", "permit", 1)
	allow := []byte("[" + rule + "]")
	operator := []byte(format(`{"exceptions":[%s],"management":[%s],"forbidden":[%s]}`, rule, rule, rule))
	noException := []byte(format(`{"exceptions":[],"management":[%s],"forbidden":[%s]}`, rule, rule))
	for _, tc := range []struct {
		candidate, operator []byte
		reason              string
		overlap             bool
	}{
		{allow, operator, "isolation_violation", false},
		{[]byte("[]"), operator, "missing_management", false},
		{allow, noException, "isolation_violation", true},
	} {
		inputs := [][]byte{[]byte("[]"), tc.candidate, tc.operator}
		for i, path := range paths {
			write(path, inputs[i])
		}
		e, err := NewEngine(ctx, f, DefaultBudget)
		if err != nil {
			t.Fatal(err)
		}
		d, err := e.Compare(ctx)
		w := d.Violations[tc.reason]
		reasons := 1
		if tc.overlap {
			reasons++
			if !sameJSON(w, d.Violations["unauthorized"]) {
				t.Fatal("different packets for coincident obligations", d.Violations)
			}
		}
		if err != nil || len(d.Violations) != reasons || w.Src != "255.255.255.255" || w.Dport != 65535 {
			t.Fatal(tc.reason, d, err)
		}
		if testing.Short() {
			continue
		}
		measure, err := e.Measure(ctx, "..")
		if err != nil {
			t.Fatal(err)
		}
		want := object{"unauthorized": "0", "missing_management": "0", "isolation_violation": "0"}
		want[tc.reason] = "1"
		if tc.overlap {
			want["unauthorized"] = "1"
		}
		counts := measure["counts"].(object)
		for reason, n := range want {
			if counts[reason] != n {
				t.Fatalf("%s: measured %s = %v, want %s", tc.reason, reason, counts[reason], n)
			}
		}
		if measure["impact"].(object)["violating"] != "1" {
			t.Fatal("wrong union of violations", measure["impact"])
		}
		_, err = e.Verify(ctx, "..")
		var rejection *Rejection
		if !errors.As(err, &rejection) || rejection.Code != 1 {
			t.Fatal("expected checked rejection", err)
		}
		result := document(rejection.Report).(object)
		hits := result["violations"].(object)
		if !sameJSON(hits, document(encodeTest(t, d.Violations))) {
			t.Fatal("checked witness differs from Compare", hits, d.Violations)
		}
		path := filepath.Join(t.TempDir(), "report")
		write(path, rejection.Report)
		check := func(match bool) {
			t.Helper()
			got, err := Recheck(ctx, "..", "verify", paths, path, DefaultBudget)
			if match && (got != "FAIL" || err != nil) || !match && (got != "" || err == nil) {
				t.Fatal(tc.reason, got, err)
			}
		}
		check(true)
		for i, file := range paths {
			write(file, append([]byte(" "), inputs[i]...))
			check(false)
			write(file, inputs[i])
		}
		for _, field := range []string{"binding_sha256", "certificate_sha256"} {
			saved := result[field]
			result[field] = digest(nil)
			write(path, encodeTest(t, result))
			check(false)
			result[field] = saved
		}
		hits[tc.reason].(object)["dport"] = 65534
		write(path, encodeTest(t, result))
		check(false)
	}
}
