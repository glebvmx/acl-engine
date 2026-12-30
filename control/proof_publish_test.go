// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Observe the cancellation check just before publication without timing
// a concurrent writer or adding a hook to the verifier.
type proofPublishContext struct {
	context.Context
	check func()
}

func (c proofPublishContext) Err() error {
	c.check()
	return c.Context.Err()
}

func TestProofPublish(t *testing.T) {
	dir := t.TempDir()
	data := []byte("complete proof")
	id := digest(data)
	path := filepath.Join(dir, id+".antt")
	entries := func() []os.DirEntry {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	checkFile := func(want []byte) os.FileInfo {
		t.Helper()
		if files := entries(); len(files) != 1 || files[0].Name() != id+".antt" {
			t.Fatal("unexpected evidence files", files)
		}
		info, err := os.Lstat(path)
		if err != nil || !workspaceFile(info) || info.Mode().Perm() != 0600 {
			t.Fatal("invalid proof file", info, err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatal("unexpected proof bytes", err)
		}
		return info
	}
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	conflict := []byte("conflict")
	for _, stop := range []bool{true, false} {
		triggered := false
		hook := proofPublishContext{Context: ctx}
		if stop {
			hook.Context = canceled
		}
		hook.check = func() {
			files := entries()
			if triggered || len(files) == 0 {
				return
			}
			if len(files) != 1 || filepath.Ext(files[0].Name()) == ".antt" {
				t.Fatal("premature proof publication", files)
			}
			raw, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
			if err != nil || !bytes.Equal(raw, data) {
				t.Fatal("incomplete temporary file", err)
			}
			triggered = true
			if stop {
				cancel()
			} else if err := os.WriteFile(path, conflict, 0600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := saveProof(hook, dir, data)
		if !triggered || got != "" || err == nil {
			t.Fatal("published canceled or conflicting proof", got, err)
		}
		if stop && (!errors.Is(err, context.Canceled) || len(entries()) != 0) {
			t.Fatal("canceled publication left evidence", err)
		}
	}
	existing := checkFile(conflict)
	if got, err := saveProof(ctx, dir, data); err == nil || got != "" || !os.SameFile(existing, checkFile(conflict)) {
		t.Fatal("replaced conflicting evidence", got, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got, err := saveProof(ctx, dir, data); err != nil || got != id {
		t.Fatal("failed publication", got, err)
	}
	first := checkFile(data)
	if got, err := saveProof(ctx, dir, data); err != nil || got != id || !os.SameFile(first, checkFile(data)) {
		t.Fatal("failed reuse", got, err)
	}
}
