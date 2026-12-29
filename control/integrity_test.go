// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// Exercise a caller mutation at a deterministic point without racing a read.
type onFirstCheck struct {
	context.Context
	once   sync.Once
	change func()
}

func (c *onFirstCheck) Err() error {
	c.once.Do(c.change)
	return c.Context.Err()
}

func TestRecommendationSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	path := removalInput(t, httpsPermit, httpsPermit)
	pos := []int{0}
	r, err := CheckRemoval(ctx, "..", path, pos, DefaultBudget)
	if err != nil || r.Status != "EQUIVALENT" {
		t.Fatal(err, r.Status)
	}
	want := bytes.Clone(r.Final)
	i := bytes.Index(r.Final, []byte("[443,443]"))
	if i < 0 {
		t.Fatal("port range missing")
	}
	change := func() { r.Final[i+7] = '4' }
	change()
	if b, e := r.Recommend(ctx, path, pos); e == nil || b != nil {
		t.Fatal("accepted an edited recommendation")
	}
	copy(r.Final, want)
	got, err := r.Recommend(&onFirstCheck{Context: ctx, change: change}, path, pos)
	if err != nil || bytes.Equal(r.Final, want) || !bytes.Equal(got, want) || digest(got) != r.Candidate {
		t.Fatal("recommendation did not preserve checked bytes", err)
	}
}

func TestExecutionReportOwnership(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	inspect := func() object {
		t.Helper()
		r, err := Inspect(context.Background(), "..", "execution", []string{"../examples/hooks.json", "../examples/hooks-query.json"}, DefaultBudget)
		if err != nil || r["status"] != "FAIL" || r["verdict"] != "drop" {
			t.Fatal("unexpected execution", err, r)
		}
		return r
	}
	first := inspect()
	path := first["path"].([]string)
	if len(path) != 3 {
		t.Fatal(path)
	}
	want := slices.Clone(path)
	defer copy(path, want)
	path[2] = "display-only"
	next := inspect()
	if !slices.Equal(next["path"].([]string), want) || !reflect.DeepEqual(next["trace"], first["trace"]) {
		t.Error("editing an earlier result affected a new inspection")
	}
}

func requireUnknownLive(t *testing.T, live LiveFiles) {
	t.Helper()
	ctx := context.Background()
	check := func(mode string, report []byte, err error) {
		t.Helper()
		var r *Rejection
		if !errors.As(err, &r) || r.Code != 2 || report != nil {
			t.Errorf("%s expected UNKNOWN without approval, got %v", mode, err)
		}
	}
	a, err := VerifyLive(ctx, "..", live, DefaultBudget)
	check("v1", a.Report(), err)
	b, err := VerifyLiveCounters(ctx, "..", live, 1, DefaultBudget)
	check("v2", b.Report(), err)
}

func TestCompilerProvenance(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	base := os.Getenv("RATTLE_ROOT")
	compiler, err := os.ReadFile(filepath.Join(base, "build", "rattle"))
	if err != nil || !filepath.IsAbs(base) {
		t.Fatal("absolute toolchain required", err)
	}
	a, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	b, err := VerifyLiveCounters(ctx, "..", live, 1, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	compilerHash := digest(compiler)
	checkCompiler := func(data []byte) {
		t.Helper()
		var r struct{ Components map[string]json.RawMessage }
		if json.Unmarshal(data, &r) != nil || string(r.Components["compiler_sha256"]) != `"`+compilerHash+`"` {
			t.Error("compiler digest mismatch")
		}
	}
	checkCompiler(a.Report())
	checkCompiler(b.Report())
	t.Logf("live compiler_sha256=%s", compilerHash)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, base)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RATTLE_ROOT", rel)
	if _, err := components(ctx, ".."); err == nil {
		t.Error("accepted a relative toolchain")
	}
	requireUnknownLive(t, live)
	// Both grants must be spent even if the absolute path is later restored.
	for _, root := range []string{rel, base} {
		t.Setenv("RATTLE_ROOT", root)
		if tx, e := a.Consume(ctx, live, a.Report()); e == nil || tx != nil {
			t.Error("v1 returned an untrusted batch")
		}
		if tx, _, e := b.Consume(ctx, live, 1, b.Report()); e == nil || tx != nil {
			t.Error("v2 returned an untrusted batch")
		}
	}

	// Lexical cleaning would hash the marker in tmp instead of the compiler
	// in base. The shell resolves link before following its parent.
	tmp := t.TempDir()

	// A line break must not reach the toolchain or its checksum check.
	for _, name := range []string{"line\nbreak", "trailing\n", "carriage\rreturn"} {
		bad := filepath.Join(tmp, name)
		if err := os.Mkdir(bad, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RATTLE_ROOT", bad)
		if _, err := liveCompilerRoot(); err == nil {
			t.Errorf("accepted invalid path %q", name)
		}
		alias := filepath.Join(t.TempDir(), "root")
		if err := os.Symlink(bad, alias); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RATTLE_ROOT", alias)
		if _, err := liveCompilerRoot(); err == nil {
			t.Errorf("accepted link to %q", name)
		}
	}
	if err := os.Mkdir(filepath.Join(tmp, "build"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "build", "rattle"), []byte("different compiler"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(filepath.Join(base, "build"), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RATTLE_ROOT", link+"/..")
	v1, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := VerifyLiveCounters(ctx, "..", live, 1, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	checkCompiler(v1.Report())
	checkCompiler(v2.Report())
	t.Setenv("RATTLE_ROOT", tmp)
	if tx, e := v1.Consume(ctx, live, v1.Report()); e == nil || tx != nil {
		t.Error("v1 accepted a different compiler")
	}
	if tx, _, e := v2.Consume(ctx, live, 1, v2.Report()); e == nil || tx != nil {
		t.Error("v2 accepted a different compiler")
	}
}
