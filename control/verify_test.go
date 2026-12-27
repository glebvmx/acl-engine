// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

func fixture(t *testing.T, files Files) (receipt, []byte) {
	t.Helper()
	in, err := fingerprint(files)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("{\"nftables\":[]}\n")
	r := receipt{Binding: digest([]byte("binding")), Certificate: digest([]byte("certificate")), Input: in,
		Ruleset: data, Digest: digest(data), Schema: "rattle-acl-engine/v1", Status: "PASS"}
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return r, append(wire, '\n')
}

func TestRejectReports(t *testing.T) {
	r, good := fixture(t, exampleFiles(t))
	if _, err := decode(good, r.Input); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"FAIL", "UNKNOWN", "EQUIVALENT", "pass", ""} {
		if _, err := decode(bytes.Replace(good, []byte("PASS"), []byte(status), 1), r.Input); err == nil {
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
		if _, err := decode(bad, r.Input); err == nil {
			t.Error(name)
		}
	}
}

func TestStale(t *testing.T) {
	files := exampleFiles(t)
	if _, err := (Approval{}).Transaction(files); err == nil {
		t.Fatal("empty approval")
	}
	r, wire := fixture(t, files)
	a, err := decode(wire, r.Input)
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

func TestLocalVerifier(t *testing.T) {
	if testing.Short() {
		t.Skip("requires exclusive access to the Rattle verifier")
	}
	files := exampleFiles(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	a, err := Verify(ctx, "..", files)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.Transaction(files)
	if err != nil || !bytes.Contains(tx, []byte("rattle_acl")) {
		t.Fatal("missing table", err)
	}
	// Exercise these exact approved bytes in a disposable network namespace.
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--",
		"python3", "-BEs", "scripts/netns.py", parent, "--approved-transaction")
	cmd.Dir = ".."
	cmd.Stdin = bytes.NewReader(tx)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated transaction failed: %v %s", err, out)
	}
	t.Logf("%s", out)
	files.Candidate = filepath.Join("..", "examples", "candidate.json")
	if _, err = a.Transaction(files); err == nil {
		t.Fatal("old approval reused")
	}
	for _, code := range []int{1, 2} {
		if code == 2 {
			files.Candidate = files.Operator
		}
		failed, err := Verify(ctx, "..", files)
		var rejection *Rejection
		if !errors.As(err, &rejection) || rejection.Code != code || !json.Valid(rejection.Report) {
			t.Fatal(code, err)
		}
		if _, err = failed.Transaction(files); err == nil {
			t.Fatal("failed approval became usable")
		}
	}
}
