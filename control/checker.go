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
		if e := os.WriteFile(filepath.Join(root, ".work", "proof-error.log"), log, 0600); e != nil {
			return e
		}
		return errors.New("AnTT check incomplete or rejected, see .work/proof-error.log")
	}
	return nil
}

func saveProof(ctx context.Context, work string, data []byte) (string, error) {
	id := digest(data)
	path := filepath.Join(work, id+".antt")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err == nil {
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return "", writeErr
		}
		if closeErr != nil {
			return "", closeErr
		}
	} else if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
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
func checkTerms(ctx context.Context, root string, term, binding []byte) (proofIDs, error) {
	return checkModel(ctx, root, term, binding, "Input", "PacketSets")
}

// Unlike the local modules, the dependency providing classify is read
// by Bazel from the core target. Pin it across the proof call. Callers
// must keep the trusted checkout stable for the duration of the check.
func checkAnalysisTerms(ctx context.Context, root string, term, binding []byte, extra ...string) (proofIDs, error) {
	data, err := readRegular(ctx, modelPath(root, "Spec"), 4<<20)
	if err != nil {
		return proofIDs{}, err
	}
	names := append([]string{"Input", "PacketSets"}, extra...)
	ids, err := checkModel(ctx, root, term, binding, names...)
	if err != nil {
		return proofIDs{}, err
	}
	ids.components[modelKey("Spec")] = digest(data)
	if err := requireModels(ctx, root, ids.components, append([]string{"Spec", "Coverage"}, names...)...); err != nil {
		return proofIDs{}, err
	}
	return ids, nil
}

func checkModel(ctx context.Context, root string, term, binding []byte, deps ...string) (proofIDs, error) {
	return checkModelAt(ctx, root, "", term, binding, deps...)
}

// Live approvals must use the same resolved toolchain for hashing and proof checking.
func checkModelAt(ctx context.Context, root, compilerRoot string, term, binding []byte, deps ...string) (proofIDs, error) {
	var ids proofIDs
	ids.components = map[string]string{}
	mods := append([]string{"Coverage"}, deps...)
	modules := "pub mod " + strings.Join(mods, "\npub mod ") + "\npub mod Certificate\npub mod Binding\n"
	if len(term) > 4<<20 || len(binding) > 4<<20 {
		return ids, errors.New("proof size limit")
	}
	workDir := filepath.Join(root, ".work")
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return ids, err
	}
	lock, err := os.OpenFile(filepath.Join(workDir, "verify.lock"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return ids, err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return ids, errors.New("verification workspace busy")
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
		"proofs/Lib.antt": []byte(modules), "proofs/Certificate.antt": term, "proofs/Binding.antt": binding,
	}
	for _, name := range mods {
		path := "proofs/" + name + ".antt"
		files[path], err = readRegular(ctx, filepath.Join(root, "checks", path), 4<<20)
		if err != nil {
			return ids, err
		}
	}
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
	for _, part := range []string{"theorem", "typing"} {
		info, err := os.Stat(filepath.Join(root, "bazel-bin", pkg, "check_acl."+part))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return ids, fmt.Errorf("missing %s evidence", part)
		}
	}
	for _, name := range mods {
		key := modelKey(name)
		ids.components[key] = digest(files["proofs/"+name+".antt"])
	}
	ids.coverage = digest(files["proofs/Coverage.antt"])
	ids.model = digest(files["proofs/Input.antt"])
	ids.sets = digest(files["proofs/PacketSets.antt"])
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

func modelPath(root, name string) string {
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
