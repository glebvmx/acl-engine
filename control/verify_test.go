// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func exampleFiles(t *testing.T) Files {
	t.Helper()
	dir := t.TempDir()
	paths := Files{filepath.Join(dir, "current"), filepath.Join(dir, "candidate"), filepath.Join(dir, "operator")}
	for path, name := range map[string]string{paths.Current: "current", paths.Candidate: "approved", paths.Operator: "operator"} {
		data, err := os.ReadFile(filepath.Join("..", "examples", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func fixture(t *testing.T, files Files) (receipt, []byte, snapshot) {
	t.Helper()
	in, err := fingerprint(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	data, err := expectedBatch(in.candidate)
	if err != nil {
		t.Fatal(err)
	}
	r := receipt{Binding: digest([]byte("binding")), Certificate: digest([]byte("certificate")), Input: in.hashes,
		Ruleset: data, Digest: digest(data), Schema: "rattle-acl-engine/v1", Status: "PASS"}
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return r, append(wire, '\n'), in
}

func TestReceiptCompatibility(t *testing.T) {
	r, wire, s := fixture(t, exampleFiles(t))
	a, err := decode(wire, s)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := a.ReceiptV2(); err == nil || raw != nil {
		t.Fatal("upgraded legacy receipt without a proof")
	}
	if _, err := reportObject("verify", wire); err == nil {
		t.Fatal("accepted legacy receipt for model-aware comparison")
	}
	a.models = proofModels{digest([]byte("coverage")), digest([]byte("input")), digest([]byte("sets"))}
	if raw, err := a.ReceiptV2(); err == nil || raw != nil {
		t.Fatal("issued a receipt without the core specification")
	}
	a.spec = digest([]byte("spec"))
	raw, err := a.ReceiptV2()
	if err != nil {
		t.Fatal(err)
	}
	v2, err := reportObject("verify", raw)
	if err != nil || v2["schema"] != proofSchema || v2["spec_sha256"] != a.spec || v2["coverage_sha256"] != a.models.Coverage ||
		v2["input_model_sha256"] != a.models.Model || v2["packet_sets_sha256"] != a.models.Sets ||
		v2["binding_sha256"] != r.Binding || v2["certificate_sha256"] != r.Certificate || !sameJSON(v2["input_sha256"], s.hashes) {
		t.Fatal(v2, err)
	}
	if legacy, err := a.Receipt(); err != nil || !bytes.Equal(append(legacy, '\n'), wire) {
		t.Fatal("changed v1 envelope", err)
	}
}

func TestRejectReports(t *testing.T) {
	r, good, in := fixture(t, exampleFiles(t))
	if _, err := decode(good, in); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"FAIL", "UNKNOWN", "EQUIVALENT", "pass", ""} {
		if _, err := decode(bytes.Replace(good, []byte("PASS"), []byte(status), 1), in); err == nil {
			t.Error(status)
		}
	}
	for name, bad := range map[string][]byte{
		"missing": nil, "malformed": []byte("{"), "trailing": bytes.Repeat(good, 2),
		"unknown field":          append([]byte(`{"extra":0,`), good[1:]...),
		"duplicate":              append([]byte(`{"status":"FAIL",`), good[1:]...),
		"wrong version":          bytes.Replace(good, []byte("/v1"), []byte("/v2"), 1),
		"wrong rules":            bytes.Replace(good, []byte(r.Digest), []byte(digest(nil)), 1),
		"stale proof input":      bytes.Replace(good, []byte(r.Input.Candidate), []byte(digest(nil)), 1),
		"broken proof reference": bytes.Replace(good, []byte(r.Binding), []byte("x"), 1),
	} {
		if _, err := decode(bad, in); err == nil {
			t.Error(name)
		}
	}
}

func TestRejectRehashedBatches(t *testing.T) {
	files := exampleFiles(t)
	r, _, in := fixture(t, files)
	good := r.Ruleset
	for _, bad := range [][]byte{
		[]byte("null"), []byte("{}"), []byte(`{"nftables":[]}`),
		bytes.Replace(good, []byte("16383"), []byte("8191"), 1),
		bytes.Replace(good, []byte("443"), []byte("444"), 1),
		bytes.Replace(good, []byte("rattle_acl"), []byte("other"), 1),
		bytes.Replace(good, []byte(`"policy":"drop"`), []byte(`"policy":"accept"`), 1),
		bytes.Replace(good, []byte(`"accept":null`), []byte(`"drop":null`), 1),
	} {
		if bytes.Equal(bad, good) || !json.Valid(bad) {
			t.Fatal("invalid mutation")
		}
		r.Ruleset, r.Digest = bad, digest(bad)
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		a, err := decode(append(wire, '\n'), in)
		if err == nil {
			t.Fatal("approved a mismatched batch with a matching digest")
		}
		if _, err := a.Transaction(files); err == nil {
			t.Fatal("usable batch after rejection")
		}
	}
}

func TestInputDeadline(t *testing.T) {
	files := exampleFiles(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	missing := Files{"missing", "missing", "missing"}
	if _, err := Verify(ctx, "..", missing); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired context should stop before opening inputs, got %v", err)
	}
	_, wire, in := fixture(t, files)
	a, err := decode(wire, in)
	if err != nil {
		t.Fatal(err)
	}
	files.Candidate = filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(files.Candidate, 0600); err != nil {
		t.Fatal(err)
	}
	// Never connect a writer. Both entry points must reject before reading.
	done := make(chan error, 2)
	go func() {
		_, err := Verify(context.Background(), "..", files)
		done <- err
		_, err = a.Transaction(files)
		done <- err
	}()
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err == nil || err.Error() != "expected a regular file" {
				t.Fatalf("expected regular-file rejection, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked on FIFO")
		}
	}
}

func isolatedWorker(t *testing.T, worker string) string {
	t.Helper()
	root := t.TempDir()
	checks, err := filepath.Abs("../checks")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(checks, filepath.Join(root, "checks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "specs"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Spec", "Coverage", "Shadow", "PacketSets", "Mixed", "Measure"} {
		spec, err := os.ReadFile(modelPath("..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(modelPath(root, name), spec, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "scripts"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "toolchain.sh"), []byte(worker), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSpecDriftDuringProof(t *testing.T) {
	// Simulate a persistent edit after capturing the model. The checker
	// must reject it before looking for build artifacts or saving evidence.
	root := isolatedWorker(t, "build() { echo >> specs/Lib.antt; }\n")
	p := proposal{report: object{}, claim: "test", binding: "test"}
	if got, err := p.check(context.Background(), root, nil); got != nil || err == nil || err.Error() != "proof model changed: Spec" {
		t.Fatal(got, err)
	}
	if files, err := filepath.Glob(filepath.Join(root, ".work", "*.antt")); err != nil || len(files) != 0 {
		t.Fatal("unexpected evidence", files, err)
	}
}

func TestCancelBuild(t *testing.T) {
	root := isolatedWorker(t, "build() { touch ready; (sleep 0.4; touch late) & wait; }\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- buildProof(ctx, root, "//ignored", "")
	}()
	for {
		if _, err := os.Stat(filepath.Join(root, "ready")); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("worker exited before cancellation: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancellation result %v", err)
	}
	time.Sleep(550 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(root, "late")); !os.IsNotExist(err) {
		t.Fatal("worker completed after cancellation")
	}
}

func TestStale(t *testing.T) {
	files := exampleFiles(t)
	if _, err := (Approval{}).Transaction(files); err == nil {
		t.Fatal("empty approval")
	}
	r, wire, in := fixture(t, files)
	a, err := decode(wire, in)
	if err != nil {
		t.Fatal(err)
	}
	first, err := a.Transaction(files)
	if err != nil {
		t.Fatal(err)
	}
	first[0] = '!'
	next, err := a.Transaction(files)
	if err != nil || !bytes.Equal(next, r.Ruleset) {
		t.Fatal("mutable approval")
	}
	for _, name := range []string{files.Current, files.Candidate, files.Operator} {
		before, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, append(before, ' '), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = a.Transaction(files); err == nil {
			t.Fatal("stale result", name)
		}
		if err = os.WriteFile(name, before, 0600); err != nil {
			t.Fatal(err)
		}
	}
	a.result.Ruleset[0] = '!'
	if _, err = a.Transaction(files); err == nil {
		t.Fatal("altered transaction")
	}
}

func TestBatchProjection(t *testing.T) {
	rows := []object{}
	for _, proto := range protocols {
		for i := 0; i <= 32; i++ {
			row := fixtureRule(proto, fmt.Sprintf("192.0.2.199/%d", i), fmt.Sprintf("198.51.100.44/%d", 32-i), i)
			if i%2 == 0 {
				row["action"] = "deny"
			}
			if proto == "icmp" {
				delete(row, "sport")
				delete(row, "dport")
			}
			rows = append(rows, row)
		}
	}
	for _, list := range [][]object{{}, rows} {
		data, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		p, err := parsePolicies(snapshot{current: []byte("[]"), candidate: data}, true)
		if err != nil {
			t.Fatal(err)
		}
		want, err := expectedBatch(data)
		if err != nil {
			t.Fatal(err)
		}
		got, err := render(p[1])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("nft projection mismatch", err)
		}
	}
}

func TestLocalVerifier(t *testing.T) {
	if testing.Short() {
		t.Skip("requires exclusive access to the Rattle verifier")
	}
	files := exampleFiles(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// The OS resolves the symlink before "..". Lexical path cleaning
	// would instead select a different (rejected) ACL in the parent.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "selected", "child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("selected/child", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(files.Candidate, filepath.Join(dir, "selected", "policy")); err != nil {
		t.Fatal(err)
	}
	rejected, err := os.ReadFile("../examples/candidate.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy"), rejected, 0600); err != nil {
		t.Fatal(err)
	}
	files.Candidate = dir + "/link/../policy"
	a, err := Verify(ctx, "..", files)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.Transaction(files)
	if err != nil || !bytes.Contains(tx, []byte("rattle_acl")) {
		t.Fatal("missing table", err)
	}
	checkKernel(t, ctx, tx, files)
	if err := os.WriteFile(files.Candidate, rejected, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Transaction(files); err == nil {
		t.Fatal("old approval reused")
	}
	for _, code := range []int{1, 2} {
		if code == 2 {
			files.Candidate = files.Operator
		}
		failed, err := Verify(ctx, "..", files)
		var refusal *Rejection
		if !errors.As(err, &refusal) || refusal.Code != code || !json.Valid(refusal.Report) {
			t.Fatal(code, err)
		}
		if code == 1 {
			if errors.As(rejection(code, refusal.Report, a.result.Input), &refusal) {
				t.Fatal("stale diagnostic reached the agent")
			}
			if !bytes.Contains(refusal.Report, []byte(digest(rejected))) {
				t.Fatal("FAIL does not identify the rejected input")
			}
		}
		if _, err = failed.Transaction(files); err == nil {
			t.Fatal("failed approval became usable")
		}
	}
}

func TestEdgeRollbackAndBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local proof checker and isolated nftables")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	for _, budget := range []int{0, -1, 10_000_001} {
		if _, err := VerifyWithBudget(ctx, "..", Files{}, budget); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid budget did not stop before file I/O", budget, err)
		}
	}
	for _, size := range []int{128, 1024} {
		f := edgeFiles(t, size)
		a, err := Verify(ctx, "..", f)
		if size == 1024 {
			var r *Rejection
			if !errors.As(err, &r) || r.Code != 2 || !bytes.Contains(r.Report, []byte("budget exhausted")) {
				t.Fatal("expected UNKNOWN at default budget", err)
			}
			if _, err := a.Transaction(f); err == nil {
				t.Fatal("exhausted budget yielded a batch")
			}
			a, err = VerifyWithBudget(ctx, "..", f, 5_000_000)
		}
		if err != nil {
			t.Fatal(err)
		}
		tx, err := a.Transaction(f)
		if err != nil || len(tx) == 0 {
			t.Fatal("no transaction", err)
		}
		if size == 128 {
			checkKernel(t, ctx, tx, f)
		}
	}
}
