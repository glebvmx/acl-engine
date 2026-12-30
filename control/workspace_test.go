// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func workspaceRejection(t *testing.T, root string) []byte {
	t.Helper()
	files := exampleFiles(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type result struct {
		a   Approval
		err error
	}
	done := make(chan result, 1)
	go func() {
		a, err := Verify(ctx, root, files)
		done <- result{a, err}
	}()
	select {
	case <-ctx.Done():
		t.Fatal("verification blocked on workspace entry")
	case got := <-done:
		var r *Rejection
		if !errors.As(got.err, &r) || r.Code != 2 || !bytes.Contains(r.Report, []byte(`"status":"UNKNOWN"`)) {
			t.Fatal("expected UNKNOWN", got.err)
		}
		if tx, err := got.a.Transaction(files); err == nil || tx != nil {
			t.Fatal("workspace failure yielded a transaction")
		}
		if _, err := got.a.ReceiptV2(); err == nil {
			t.Fatal("workspace failure yielded an approval")
		}
		return r.Report
	}
	return nil
}

func rejectWorkspaceEntry(t *testing.T, name, kind string) {
	t.Helper()
	root := isolatedWorker(t, "build() { touch invoked; echo rejected; return 1; }\n")
	work := filepath.Join(root, ".work")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(work, name)
	target := filepath.Join(root, "other")
	if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	switch kind {
	case "busy":
		f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	case "fifo", "fifo-reader":
		err = syscall.Mkfifo(path, 0600)
		if err == nil && kind == "fifo-reader" {
			// Opening for writing will succeed. Stat must still reject it.
			reader, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer reader.Close()
		}
	case "symlink":
		err = os.Symlink(target, path)
	case "hardlink":
		err = os.Link(target, path)
	case "directory":
		err = os.Mkdir(path, 0700)
	}
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	report := workspaceRejection(t, root)
	if kind == "busy" && !bytes.Contains(report, []byte("workspace busy")) {
		t.Fatal("missing lock contention diagnostic", string(report))
	}
	_, err = os.Stat(filepath.Join(root, "invoked"))
	if name == "verify.lock" {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("proof started without a valid lock", err)
		}
	} else if err != nil || !bytes.Contains(report, []byte("invalid proof error log")) {
		t.Fatal("expected failed proof and rejected log destination", err, string(report))
	}
	if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) {
		t.Fatal("replaced workspace entry", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "untouched" {
		t.Fatal("modified unrelated file", err)
	}
}

func TestProofWorkspaceLock(t *testing.T) {
	for _, kind := range []string{"busy", "fifo", "fifo-reader", "symlink", "hardlink", "directory"} {
		t.Run(kind, func(t *testing.T) { rejectWorkspaceEntry(t, "verify.lock", kind) })
	}
	t.Run("linked-workspace", func(t *testing.T) {
		root, other := t.TempDir(), t.TempDir()
		if err := os.Symlink(other, filepath.Join(root, ".work")); err != nil {
			t.Fatal(err)
		}
		if report := workspaceRejection(t, root); !bytes.Contains(report, []byte("invalid verification workspace")) {
			t.Fatal(string(report))
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
			t.Fatal("wrote through a workspace link", entries, err)
		}
	})
}

// Exercise only the suite preflight. The temporary root has no project
// sources. A stub stands in for Go, the toolchain and the guest launcher.
func rejectSuiteEntry(t *testing.T, name string, flags ...string) {
	t.Helper()
	script, err := os.ReadFile("../scripts/verify.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, dir := range []string{"scripts", "control", ".work"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(root, "scripts")
	if err := os.WriteFile(filepath.Join(bin, "verify.sh"), script, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"go", "toolchain.sh"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nexit 92\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, ".work", name)
	receipt := filepath.Join(root, ".work", "full-e2e.sha256")
	retire := len(flags) == 1 && flags[0] == "--netns" && path != receipt
	target := filepath.Join(root, "unrelated")
	if retire && name == "inputs.before" {
		// Both input snapshots must stay independent for the final cmp.
		target = filepath.Join(root, ".work", "inputs.after")
	}
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, create := range []func() error{
		func() error { return syscall.Mkfifo(path, 0600) },
		func() error { return os.Symlink(target, path) },
		func() error { return os.Symlink(target+".missing", path) },
		func() error { return os.Link(target, path) },
		func() error { return os.Mkdir(path, 0700) },
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if retire {
			if err := os.WriteFile(receipt, []byte("stale"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, "bash", append([]string{"scripts/verify.sh"}, flags...)...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "ACL_QEMU=" + filepath.Join(bin, "go")}
		out, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 73 || !bytes.Contains(out, []byte("Invalid verification workspace or lock (.work/"+name+")")) {
			t.Fatal("suite did not reject invalid entry", name, err, string(out))
		}
		if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) {
			t.Fatal("suite replaced invalid entry", name, err)
		}
		if _, err := os.Lstat(receipt); retire && !errors.Is(err, os.ErrNotExist) {
			t.Fatal("suite retained stale receipt", name, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "unchanged" {
		t.Fatal("suite truncated an unrelated file", err)
	}
}

func TestSuiteLocks(t *testing.T) {
	for _, name := range []string{"e2e", "verify"} {
		t.Run(name, func(t *testing.T) { rejectSuiteEntry(t, name+".lock", "--local") })
	}
}

func TestSuiteOutputs(t *testing.T) {
	t.Run("go", func(t *testing.T) { rejectSuiteEntry(t, "verify.lock", "--go") })
	t.Run("offline", func(t *testing.T) {
		for _, name := range []string{"inputs.before", "negative.log", "negative_index.log", "negative_mutation.log", "negative_network.log", "negative_domain.log"} {
			rejectSuiteEntry(t, name)
		}
	})
	t.Run("netns", func(t *testing.T) {
		for _, name := range []string{"inputs.before", "control-go.log", "inputs.after", "proofs.sha256", "e2e.sha256", "full-e2e.tmp", "full-e2e.sha256"} {
			rejectSuiteEntry(t, name, "--netns")
		}
	})
}

func TestProofErrorLog(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink", "hardlink", "directory"} {
		t.Run(kind, func(t *testing.T) { rejectWorkspaceEntry(t, "proof-error.log", kind) })
	}
	t.Run("replace", func(t *testing.T) {
		root := isolatedWorker(t, "build() { echo rejected >&2; return 1; }\n")
		work := filepath.Join(root, ".work")
		path := filepath.Join(work, "proof-error.log")
		var previous os.FileInfo
		for i := 0; i < 2; i++ {
			report := workspaceRejection(t, root)
			if !bytes.Contains(report, []byte("AnTT check incomplete")) {
				t.Fatal(string(report))
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || previous != nil && os.SameFile(previous, info) {
				t.Fatal("expected a fresh private diagnostic file", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "rejected\n" {
				t.Fatal("incomplete proof diagnostic", err)
			}
			previous = info
		}
		if entries, err := os.ReadDir(work); err != nil || len(entries) != 2 {
			t.Fatal("expected only the lock and log", entries, err)
		}
	})
}
