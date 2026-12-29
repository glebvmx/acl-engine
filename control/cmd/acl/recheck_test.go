// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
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
		{"forwarding", "PASS", "paths", []string{"tracking-current", "tracking-approved", "tracking-operator", "forward-bindings", "forward-routes", "forward-pin"}},
		{"forwarding", "FAIL", "view", []string{"tracking-current", "tracking-rejected", "tracking-operator", "forward-bindings", "forward-routes", "forward-pin"}},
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

// Recheck reads the files before acquiring the proof lock. Change one file
// while that lock is held, without a timer or a concurrent test writer.
type editDuringProof struct {
	context.Context
	lock *os.File
	once sync.Once
	edit func()
}

func (c *editDuringProof) Err() error {
	fd := int(c.lock.Fd())
	switch syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB) {
	case nil:
		if err := syscall.Flock(fd, syscall.LOCK_UN); err != nil {
			return err
		}
	case syscall.EWOULDBLOCK:
		c.once.Do(c.edit)
	}
	return c.Context.Err()
}

func TestMeasuredRecheck(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	report := filepath.Join(dir, "counts.json")
	inputs := []string{"../../../examples/current.json", "../../../examples/candidate.json", "../../../examples/operator.json"}
	check := func(data []byte, code int, message string) {
		t.Helper()
		if err := os.WriteFile(report, data, 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		args := append(append([]string{"recheck", "-root", "../../..", "measure"}, inputs...), report)
		if got := run(ctx, args, &out); got != code || !bytes.Contains(out.Bytes(), []byte(message)) {
			t.Fatalf("recheck returned %d: %s", got, out.String())
		}
		if code == 2 {
			var result map[string]string
			if json.Unmarshal(out.Bytes(), &result) != nil || result["status"] != "UNKNOWN" {
				t.Fatal("expected UNKNOWN", out.String())
			}
		}
	}
	check([]byte(`{"schema":"ipv4-volumes/v1","status":"PASS"}`), 2, "measurement")
	if testing.Short() {
		return
	}
	var out bytes.Buffer
	if run(ctx, append([]string{"measure", "-root", "../../.."}, inputs...), &out) != 0 {
		t.Fatal(out.String())
	}
	raw := out.Bytes()
	var pins struct {
		Files map[string]string `json:"input_sha256"`
		Model string            `json:"input_model_sha256"`
	}
	if err := json.Unmarshal(raw, &pins); err != nil || len(pins.Files) != 3 {
		t.Fatal("missing measurement inputs", err)
	}
	hash := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	for i, key := range []string{"current", "candidate", "operator"} {
		if pins.Files[key] != hash(inputs[i]) {
			t.Fatal("incorrect document digest", key)
		}
	}
	if pins.Model != hash("../../../checks/proofs/Input.antt") {
		t.Fatal("incorrect input model digest")
	}
	check(raw, 0, `"status":"MATCH"`)
	for _, field := range []string{"unauthorized", "violating"} {
		bad := bytes.Replace(raw, []byte(`"`+field+`":"4278190080"`), []byte(`"`+field+`":"0"`), 1)
		if bytes.Equal(bad, raw) {
			t.Fatal("missing volume", field)
		}
		check(bad, 2, "report differs")
	}
	check(bytes.Replace(raw, []byte(`"counts":`), []byte(`"counts":{},"counts":`), 1), 2, "duplicate")

	lock, err := os.Open("../../../.work/verify.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	candidate, err := os.ReadFile(inputs[1])
	if err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(dir, "candidate.json")
	if err := os.WriteFile(copyPath, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	inputs[1] = copyPath
	ctx = &editDuringProof{Context: ctx, lock: lock, edit: func() {
		if err := os.WriteFile(copyPath, append(candidate, ' '), 0600); err != nil {
			t.Error(err)
		}
	}}
	check(raw, 2, "inputs changed during recheck")
}
