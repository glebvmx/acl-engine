// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRecheckCLI(t *testing.T) {
	ctx := context.Background()
	report := filepath.Join(t.TempDir(), "result.json")
	check := func(t *testing.T, args []string, code int) []byte {
		t.Helper()
		var out bytes.Buffer
		if got := run(ctx, args, &out); got != code {
			t.Fatalf("%v returned %d, want %d: %.300s", args, got, code, out.Bytes())
		}
		return out.Bytes()
	}
	store := func(t *testing.T, data []byte) {
		t.Helper()
		if err := os.WriteFile(report, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check(t, []string{"recheck"}, 2)
	for _, raw := range []string{`null`, `{"status":"PASS","status":"FAIL"}`, `{"status":"UNKNOWN"}`, `{"status":[]} `, `{"status":"MATCH"}{}`} {
		store(t, []byte(raw))
		out := check(t, []string{"recheck", "execution", "../../../examples/hooks.json", "../../../examples/hooks-query.json", report}, 2)
		if !bytes.Contains(out, []byte("expected a conclusive report")) && !bytes.Contains(out, []byte("duplicate or invalid JSON key")) && !bytes.Contains(out, []byte("trailing")) {
			t.Fatal("unexpected report validation error", string(out))
		}
	}
	if testing.Short() {
		return
	}
	for _, c := range []struct {
		mode, status, field string
		files               []string
	}{
		{"verify", "PASS", "ruleset", []string{"current", "approved", "operator"}},
		{"verify", "FAIL", "violations", []string{"current", "candidate", "operator"}},
		{"profile", "PASS", "profile_sha256", []string{"current", "profile-approved", "profile-operator"}},
		{"profile", "FAIL", "binding", []string{"current", "profile-rejected", "profile-operator"}},
		{"execution", "FAIL", "trace", []string{"hooks", "hooks-query"}},
		{"execution", "MATCH", "path", []string{"hooks", "hooks-query"}},
		{"tracking", "PASS", "tracking_sha256", []string{"tracking-current", "tracking-approved", "tracking-operator"}},
		{"translation", "PASS", "choice_count", []string{"current", "nat-approved", "nat-operator", "nat-bindings"}},
		{"routing", "PASS", "generation", []string{"current", "route-candidate", "route-operator", "route-primary", "query-primary"}},
		{"tracking", "FAIL", "view", []string{"tracking-current", "tracking-rejected", "tracking-operator"}},
		{"translation", "FAIL", "restored", []string{"current", "nat-rejected", "nat-operator", "nat-bindings"}},
		{"routing", "FAIL", "paths", []string{"current", "route-candidate", "route-operator", "route-fallback", "query-fallback"}},
	} {
		t.Run(c.mode+"-"+c.status, func(t *testing.T) {
			var files []string
			for _, f := range c.files {
				files = append(files, "../../../examples/"+f+".json")
			}
			if c.status == "MATCH" {
				raw, err := os.ReadFile(files[1])
				if err != nil {
					t.Fatal(err)
				}
				files[1] = filepath.Join(t.TempDir(), "drop.json")
				if err := os.WriteFile(files[1], bytes.Replace(raw, []byte("accept"), []byte("drop"), 1), 0600); err != nil {
					t.Fatal(err)
				}
			}
			code := 0
			if c.status == "FAIL" {
				code = 1
			}
			data := check(t, append([]string{c.mode, "-root", "../../.."}, files...), code)
			store(t, data)
			args := append(append([]string{"recheck", "-root", "../../..", c.mode}, files...), report)
			out := check(t, args, code)
			var result map[string]string
			if json.Unmarshal(out, &result) != nil || len(result) != 3 || result["kind"] != "recheck" || result["status"] != c.status || result["model"] != c.mode {
				t.Fatal(string(out))
			}
			// All required inputs exist and this report just replayed. A
			// permissive decoder would silently accept the duplicate status.
			duplicate := bytes.Replace(data, []byte("{"), []byte(`{"status":"`+c.status+`",`), 1)
			store(t, duplicate)
			if !bytes.Contains(check(t, args, 2), []byte("duplicate or invalid JSON key")) {
				t.Fatal("duplicate status passed preflight")
			}
			var m map[string]json.RawMessage
			if json.Unmarshal(data, &m) != nil || m[c.field] == nil {
				t.Fatal("missing field", c.field)
			}
			m[c.field] = json.RawMessage(`"altered"`)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			store(t, raw)
			if !bytes.Contains(check(t, args, 2), []byte("report differs")) {
				t.Fatal("wrong rejection")
			}
		})
	}
}
