// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const buildFile = `load("@rattle//bazel:rules.bzl", "rattle_library")
rattle_library(name = "check_acl", deps = ["//:rattle_net_acl"])
`

type proofIDs struct {
	binding, certificate, coverage, model, sets string
	components                                  map[string]string
}

func buildProof(ctx context.Context, root, target, compilerRoot string) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-euo", "pipefail", "-c", `source scripts/toolchain.sh; build "$1"`, "proof", target)
	cmd.Dir = root
	if compilerRoot != "" {
		cmd.Env = append(cmd.Environ(), "RATTLE_ROOT="+compilerRoot)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 5 * time.Second
	log, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		if e := saveProofError(filepath.Join(root, ".work"), log); e != nil {
			return e
		}
		return errors.New("AnTT check incomplete or rejected, see .work/proof-error.log")
	}
	return nil
}

// The verifier and the suite share a trusted workspace. Reject aliases and
// special files left there before opening a diagnostic or taking a lock.
func workspaceFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && st.Nlink == 1 && st.Uid == uint32(os.Geteuid())
}

func checkWorkspace(work string) error {
	if info, err := os.Lstat(work); err != nil || !info.IsDir() {
		return errors.New("invalid verification workspace")
	}
	return nil
}

func saveProofError(work string, log []byte) error {
	path := filepath.Join(work, "proof-error.log")
	if info, err := os.Lstat(path); err == nil {
		if !workspaceFile(info) {
			return errors.New("invalid proof error log")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Never open the old destination for writing. Publish the complete
	// diagnostic by replacing its directory entry under the proof lock.
	return publishProofFile(work, ".proof-error-*", log, func(tmp string) error {
		return os.Rename(tmp, path)
	})
}

// Only a complete, closed file can become visible under the final name.
func publishProofFile(work, pattern string, data []byte, publish func(string) error) error {
	f, err := os.CreateTemp(work, pattern)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return publish(f.Name())
}

func saveProof(ctx context.Context, work string, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := checkWorkspace(work); err != nil {
		return "", err
	}
	id := digest(data)
	path := filepath.Join(work, id+".antt")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		err = publishProofFile(work, ".proof-*", data, func(tmp string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			// Link never replaces evidence that appeared after Lstat.
			return os.Link(tmp, path)
		})
		if err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err = os.Lstat(path)
	}
	// The temporary link is gone after successful publication. A second
	// name left by an interrupted writer needs explicit reconciliation.
	if err != nil || !workspaceFile(info) {
		return "", errors.New("invalid evidence file")
	}
	got, err := readRegular(ctx, path, 4<<20)
	if err != nil || !bytes.Equal(got, data) {
		return "", errors.New("conflicting proof evidence")
	}
	return id, nil
}

// The lock is shared with the standalone suite. Only a generated directory
// name reaches the shell. Both AnTT terms are checked in one fresh package.
func checkTerms(ctx context.Context, root string, term, binding []byte, extra ...string) (proofIDs, error) {
	names := append([]string{"Input", "PacketSets"}, extra...)
	return checkModel(ctx, root, term, binding, names...)
}

// Bazel reads the shared dependency from the core target, outside the
// generated proof directory. Callers must keep the trusted checkout stable.
func specDigest(ctx context.Context, root string) (string, error) {
	data, err := readRegular(ctx, modelPath(root, "Spec"), 4<<20)
	if err != nil {
		return "", err
	}
	return digest(data), nil
}

func checkModel(ctx context.Context, root string, term, binding []byte, deps ...string) (proofIDs, error) {
	return checkModelAt(ctx, root, "", term, binding, deps...)
}

// Live approvals must use the same resolved toolchain for hashing and proof checking.
func checkModelAt(ctx context.Context, root, compilerRoot string, term, binding []byte, deps ...string) (proofIDs, error) {
	var ids proofIDs
	ids.components = map[string]string{}
	mods := append([]string{"Coverage"}, deps...)
	var modules strings.Builder
	if len(term) > 4<<20 || len(binding) > 4<<20 {
		return ids, errors.New("proof size limit")
	}
	workDir := filepath.Join(root, ".work")
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return ids, err
	}
	if err := checkWorkspace(workDir); err != nil {
		return ids, err
	}
	// LOCK_NB only covers flock. In particular, opening a FIFO for writing
	// can block before a descriptor exists, outside the build deadline.
	flags := os.O_CREATE | os.O_WRONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY | syscall.O_NOFOLLOW
	lock, err := os.OpenFile(filepath.Join(workDir, "verify.lock"), flags, 0600)
	if err != nil {
		return ids, err
	}
	defer lock.Close()
	if info, err := lock.Stat(); err != nil || !workspaceFile(info) {
		return ids, errors.New("invalid verification lock")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ids, errors.New("verification workspace busy")
	}
	ids.components[modelKey("Spec")], err = specDigest(ctx, root)
	if err != nil {
		return ids, err
	}
	dir, err := os.MkdirTemp(workDir, "proof_")
	if err != nil {
		return ids, err
	}
	defer os.RemoveAll(dir)
	for _, name := range []string{"src", "proofs"} {
		if err = os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return ids, err
		}
	}
	files := map[string][]byte{
		"BUILD.bazel": []byte(buildFile), "src/lib.rt": []byte("#![total]\n"),
		"proofs/Certificate.antt": term, "proofs/Binding.antt": binding,
	}
	for _, name := range mods {
		data, err := readRegular(ctx, modelPath(root, name), 4<<20)
		if err != nil {
			return ids, err
		}
		ids.components[modelKey(name)] = digest(data)
		if packaged(name) {
			fmt.Fprintf(&modules, "pub use Rattle.rattle_net_acl.specs.%s as %s\n", name, name)
		} else {
			fmt.Fprintf(&modules, "pub mod %s\n", name)
			files["proofs/"+name+".antt"] = data
		}
	}
	files["proofs/Lib.antt"] = []byte(modules.String() + "pub mod Certificate\npub mod Binding\n")
	for name, data := range files {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return ids, err
		}
	}
	pkg := ".work/" + filepath.Base(dir)
	if err = buildProof(ctx, root, "//"+pkg+":check_acl", compilerRoot); err != nil {
		return ids, err
	}
	for name, data := range files {
		got, err := readRegular(ctx, filepath.Join(dir, name), 4<<20)
		if err != nil || !bytes.Equal(data, got) {
			return ids, errors.New("proof inputs changed while checking")
		}
	}
	if err := requireModels(ctx, root, ids.components, append([]string{"Spec"}, mods...)...); err != nil {
		return ids, err
	}
	for _, part := range []string{"theorem", "typing"} {
		info, err := os.Stat(filepath.Join(root, "bazel-bin", pkg, "check_acl."+part))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return ids, fmt.Errorf("missing %s evidence", part)
		}
	}
	ids.coverage = ids.components[modelKey("Coverage")]
	ids.model = digest(files["proofs/Input.antt"])
	ids.sets = ids.components[modelKey("PacketSets")]
	ids.certificate, err = saveProof(ctx, workDir, term)
	if err != nil {
		return ids, err
	}
	ids.binding, err = saveProof(ctx, workDir, binding)
	return ids, err
}

func modelKey(name string) string {
	// input_sha256 is reserved for the submitted documents.
	if name == "Input" {
		return "input_model_sha256"
	}
	return strings.ToLower(name) + "_sha256"
}

func packaged(name string) bool {
	return name == "Coverage" || name == "PacketSets" || name == "Shadow" || name == "Measure" || name == "Mixed"
}

func modelPath(root, name string) string {
	if packaged(name) {
		return filepath.Join(root, "specs", name+".antt")
	}
	if name == "Spec" {
		return filepath.Join(root, "specs", "Lib.antt")
	}
	return filepath.Join(root, "checks", "proofs", name+".antt")
}

func requireModels(ctx context.Context, root string, models map[string]string, names ...string) error {
	for _, name := range names {
		data, err := readRegular(ctx, modelPath(root, name), 4<<20)
		if err != nil {
			return err
		}
		if digest(data) != models[modelKey(name)] {
			return errors.New("proof model changed: " + name)
		}
	}
	return ctx.Err()
}
