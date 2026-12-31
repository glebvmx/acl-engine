// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

// Keep the submitted inputs and proof references. Mutate only the recorded
// digest or the source file in an isolated root with no build tools.
func checkSpecIdentity(t *testing.T, args []string, raw []byte) {
	t.Helper()
	var report map[string]json.RawMessage
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile("../../../specs/Lib.antt")
	if err != nil || string(report["spec_sha256"]) != fmt.Sprintf(`"%x"`, sha256.Sum256(spec)) {
		t.Fatal("wrong specification digest", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "specs", "Lib.antt")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	reject := func(data []byte, reason string) {
		t.Helper()
		argv := append([]string{"recheck", "-root", dir}, args...)
		if args[0] == "replay" {
			argv = append([]string{"replay", "-root", dir}, args[1:]...)
		}
		var out bytes.Buffer
		var got record
		if run(context.Background(), append(argv, tempJSON(t, data)), &out) != 2 ||
			json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 2 ||
			got["status"] != "UNKNOWN" || got["reason"] != reason {
			t.Fatalf("%v: expected UNKNOWN %q, got %s", args, reason, out.String())
		}
	}
	changed := append(spec, '\n')
	if err := os.WriteFile(target, changed, 0600); err != nil {
		t.Fatal(err)
	}
	reject(raw, "proof model changed: Spec")
	if err := os.WriteFile(target, spec, 0600); err != nil {
		t.Fatal(err)
	}
	delete(report, "spec_sha256")
	reject(encode(t, report), "missing or invalid proof model digest: Spec")
	report["spec_sha256"] = encode(t, fmt.Sprintf("%x", sha256.Sum256(changed)))
	reject(encode(t, report), "proof model changed: Spec")
}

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
			checkSpecIdentity(t, append([]string{c.mode}, files...), data)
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
			if c.mode == "verify" {
				if string(m["schema"]) != `"rattle-acl-engine/v2"` {
					t.Fatal("incorrect proof version", string(m["schema"]))
				}
				for key, file := range map[string]string{
					"coverage_sha256": "specs/Coverage", "input_model_sha256": "checks/proofs/Input", "packet_sets_sha256": "specs/PacketSets",
				} {
					contents, err := os.ReadFile("../../../" + file + ".antt")
					if err != nil || string(m[key]) != fmt.Sprintf(`"%x"`, sha256.Sum256(contents)) {
						t.Fatal("wrong model pin", key, err)
					}
				}
				for _, key := range []string{"binding_sha256", "certificate_sha256"} {
					var id string
					if err := json.Unmarshal(m[key], &id); err != nil || len(id) != 64 {
						t.Fatal("missing proof reference", key, err)
					}
					contents, err := os.ReadFile("../../../.work/" + id + ".antt")
					if err != nil || id != fmt.Sprintf("%x", sha256.Sum256(contents)) {
						t.Fatal("wrong proof reference", key, err)
					}
				}
				// Keep both checked terms, verdict and snapshots intact.
				original := m["coverage_sha256"]
				m["coverage_sha256"] = encode(t, fmt.Sprintf("%x", sha256.Sum256([]byte("old model"))))
				store(t, encode(t, m))
				if !bytes.Contains(check(t, args, 2), []byte("proof model changed: Coverage")) {
					t.Fatal("wrong stale model diagnostic")
				}
				m["coverage_sha256"] = original
			}
			m[c.field] = json.RawMessage(`"altered"`)
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			store(t, raw)
			reason := "report differs"
			if c.field == "profile_sha256" || c.field == "tracking_sha256" {
				reason = "missing or invalid proof model digest"
			}
			if !bytes.Contains(check(t, args, 2), []byte(reason)) {
				t.Fatal("wrong rejection")
			}
		})
	}
}

func TestAnalysisRecheck(t *testing.T) {
	const prefix = "../../../examples/"
	acl := prefix + "shadow.json"
	command(t, 2, "shadows", "-budget", "1", acl)
	command(t, 2, "shadows", acl, "1")
	for _, args := range [][]string{
		{"shadow", acl}, {"shadow", acl, "bad"}, {"shadow", acl, "0", "1"},
		{"remove", acl, "0", "0"}, {"remove", acl, "-1"}, {"equivalent", acl},
	} {
		status := "EQUIVALENT"
		if args[0] == "shadow" {
			status = "NONE"
		}
		report := tempJSON(t, encode(t, record{"status": status}))
		command(t, 2, append(append([]string{"recheck"}, args...), report)...)
	}
	if testing.Short() {
		return
	}
	for _, tc := range []struct {
		mode, status string
		operands     []string
	}{
		{"equivalent", "EQUIVALENT", []string{prefix + "approved.json", prefix + "split.json"}},
		{"equivalent", "DIFFERENT", []string{prefix + "current.json", prefix + "approved.json"}},
		{"shadow", "NONE", []string{acl, "0"}},
		{"shadow", "PARTIAL", []string{acl, "1"}},
		{"shadow", "FULL", []string{acl, "2"}},
		{"remove", "EQUIVALENT", []string{acl, "2"}},
		{"remove", "DIFFERENT", []string{acl, "2", "0"}},
		{"shadows", "MATCH", []string{acl}},
	} {
		t.Run(tc.mode+"-"+tc.status, func(t *testing.T) {
			code := 0
			if tc.status == "DIFFERENT" {
				code = 1
			}
			args := append([]string{tc.mode}, tc.operands...)
			report := command(t, code, args...)
			raw := encode(t, report)
			recheck := func(code int, data []byte) record {
				return command(t, code, append(append([]string{"recheck"}, args...), tempJSON(t, data))...)
			}
			got := recheck(code, raw)
			if len(got) != 3 || got["kind"] != "recheck" || got["status"] != tc.status || got["model"] != tc.mode {
				t.Fatal("unexpected recheck", got)
			}
			if tc.mode == "equivalent" || tc.mode == "remove" {
				t.Run("identity", func(t *testing.T) {
					checkAnalysisIdentity(t, args, report)
				})
			} else {
				checkSpecIdentity(t, args, raw)
			}
			switch tc.mode {
			case "shadows":
				rows := report["rules"].([]any)
				sparse := report["candidate_shadowing"].([]any)
				if len(rows) != 4 || len(sparse) != 2 || sparse[0].(record)["shadow"] != "partial" || sparse[1].(record)["shadow"] != "full" {
					t.Fatal(report)
				}
				for i, want := range []string{"NONE", "PARTIAL", "FULL", "NONE"} {
					row := rows[i].(record)
					if row["index"] != float64(i) || row["status"] != want || row["binding"] == nil || row["certificate"] == nil || row["spec_sha256"] != report["spec_sha256"] {
						t.Fatal(row)
					}
				}
				delete(rows[2].(record), "spec_sha256")
				if got := recheck(2, encode(t, report)); got["reason"] != "inconsistent shadow specifications" {
					t.Fatal("row omitted its specification", got)
				}
				rows[2].(record)["spec_sha256"] = report["spec_sha256"]
				report["rules"] = rows[:3]
			case "shadow":
				if tc.status == "PARTIAL" {
					report["witnesses"].(record)["live"].(record)["src"] = "198.51.100.0"
				} else {
					report["index"] = 3
				}
			case "equivalent":
				if tc.status == "DIFFERENT" {
					report["changes"].(record)["added"].(record)["dport"] = 444
				} else {
					delete(report, "binding_sha256")
				}
			case "remove":
				if tc.status == "EQUIVALENT" {
					report["old_to_new"].([]any)[0] = nil
					checkRemovalDrift(t, acl, raw)
				} else {
					report["removed"].([]any)[0] = 1
				}
			}
			if got := recheck(2, encode(t, report)); got["reason"] != "report differs from fresh verification" {
				t.Fatal("wrong mismatch", got)
			}
		})
	}
}

func checkAnalysisIdentity(t *testing.T, args []string, report record) {
	t.Helper()
	schema := "ipv4-equivalence/v2"
	files := map[string]string{
		"spec_sha256":     "Spec",
		"coverage_sha256": "Coverage", "input_model_sha256": "Input", "packet_sets_sha256": "PacketSets",
	}
	if args[0] == "remove" {
		schema = "ipv4-removal/v2"
		files["removal_sha256"] = "Removal"
	}
	if report["schema"] != schema {
		t.Fatalf("expected %q, got %v", schema, report["schema"])
	}
	reject := func(m record, reason string) {
		t.Helper()
		a := append([]string{"recheck"}, args...)
		got := command(t, 2, append(a, tempJSON(t, encode(t, m)))...)
		if len(got) != 2 || got["reason"] != reason {
			t.Fatal("unexpected diagnostic", got, reason)
		}
	}
	legacy := maps.Clone(report)
	delete(legacy, "schema")
	for key := range files {
		delete(legacy, key)
	}
	reject(legacy, "recheck requires "+schema+", rerun "+args[0]+" on the original inputs")
	wrong := maps.Clone(report)
	wrong["schema"] = "rattle-acl-engine/v2"
	reject(wrong, "recheck requires "+schema+", rerun "+args[0]+" on the original inputs")

	dir := t.TempDir()
	pathFor := func(root, name string) string {
		if name == "Spec" {
			return filepath.Join(root, "specs", "Lib.antt")
		}
		if name == "Coverage" || name == "Shadow" || name == "PacketSets" {
			return filepath.Join(root, "specs", name+".antt")
		}
		return filepath.Join(root, "checks", "proofs", name+".antt")
	}
	for key, name := range files {
		data, err := os.ReadFile(pathFor("../../..", name))
		if err != nil || report[key] != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatal("wrong model identity", key, err)
		}
		path := pathFor(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		bad := maps.Clone(report)
		delete(bad, key)
		reject(bad, "missing or invalid proof model digest: "+name)
		bad[key] = nil
		reject(bad, "missing or invalid proof model digest: "+name)
		bad[key] = fmt.Sprintf("%x", sha256.Sum256(append(data, ' ')))
		reject(bad, "proof model changed: "+name)
	}

	// Keep the authentic saved report. Alter only one source file in a
	// disposable checkout. Every rejection must precede any attempt to build.
	saved := tempJSON(t, encode(t, report))
	a := append([]string{"recheck", "-root", dir}, args...)
	a = append(a, saved)
	for _, name := range files {
		file := pathFor(dir, name)
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(raw, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		var got record
		if run(context.Background(), a, &out) != 2 || json.Unmarshal(out.Bytes(), &got) != nil ||
			len(got) != 2 || got["status"] != "UNKNOWN" || got["reason"] != "proof model changed: "+name {
			t.Fatal(name, out.String())
		}
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Changing only whitespace preserves the normalized rules and witnesses.
	if report["status"] == "EQUIVALENT" {
		for i, path := range args[1:] {
			if i > 0 && args[0] == "remove" {
				break
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			b := append([]string{"recheck"}, args...)
			b[i+2] = tempJSON(t, append(raw, ' '))
			got := command(t, 2, append(b, saved)...)
			if got["reason"] != "report differs from fresh verification" {
				t.Fatal("stale raw input", got)
			}
		}
	}
}

func checkRemovalDrift(t *testing.T, path string, report []byte) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	current := tempJSON(t, src)
	lock, err := os.Open("../../../.work/verify.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx := &editDuringProof{Context: context.Background(), lock: lock, edit: func() {
		if err := os.WriteFile(current, append(src, ' '), 0600); err != nil {
			t.Error(err)
		}
	}}
	var out bytes.Buffer
	code := run(ctx, []string{"recheck", "-root", "../../..", "remove", current, "2", tempJSON(t, report)}, &out)
	if code != 2 || !bytes.Contains(out.Bytes(), []byte("inputs changed during recheck")) {
		t.Fatal("expected input drift after proof", code, out.String())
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
	checkSpecIdentity(t, append([]string{"measure"}, inputs...), raw)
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
