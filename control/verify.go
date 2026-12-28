// SPDX-License-Identifier: Apache-2.0

// Package control consumes a local Rattle ACL Engine verification result.
// It never changes the host firewall.
package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// Files must identify the actual running policy, proposal and protected constraints.
// The caller controls the paths, repository and toolchain.
type Files struct{ Current, Candidate, Operator string }

type inputs struct {
	Candidate string `json:"candidate"`
	Current   string `json:"current"`
	Operator  string `json:"operator"`
}

type receipt struct {
	Binding     string `json:"binding_sha256"`
	Certificate string `json:"certificate_sha256"`
	Input       inputs `json:"input_sha256"`
	Ruleset     []byte `json:"ruleset"`
	Digest      string `json:"ruleset_sha256"`
	Schema      string `json:"schema"`
	Status      string `json:"status"`
}

// Approval is bound to immutable bytes from one successful local verifier run.
type Approval struct{ result receipt }

// Rejection retains the verifier's diagnostic JSON for the calling agent.
type Rejection struct {
	Code   int
	Report []byte
}

func (r *Rejection) Error() string { return fmt.Sprintf("ACL verifier exited with code %d", r.Code) }

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type snapshot struct {
	hashes    inputs
	candidate []byte
}

func readRegular(ctx context.Context, path string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A pipe without a writer would block even before Stat.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("verifier file exceeds size limit")
	}
	return data, ctx.Err()
}

func fingerprint(ctx context.Context, files Files) (snapshot, error) {
	var s snapshot
	paths := []string{files.Current, files.Candidate, files.Operator}
	fields := []*string{&s.hashes.Current, &s.hashes.Candidate, &s.hashes.Operator}
	for i, path := range paths {
		data, err := readRegular(ctx, path, 1<<20)
		if err != nil {
			return snapshot{}, err
		}
		if i == 1 {
			s.candidate = data
		}
		*fields[i] = digest(data)
	}
	return s, nil
}

// This decoder is private. An untrusted caller must not provide a PASS report.
func decode(data []byte, expected snapshot) (Approval, error) {
	var r receipt
	if len(data) > 4<<20 || json.Unmarshal(data, &r) != nil {
		return Approval{}, errors.New("invalid verifier response")
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) ||
		r.Schema != "rattle-acl-engine/v1" || r.Status != "PASS" || r.Input != expected.hashes ||
		digest(r.Ruleset) != r.Digest {
		return Approval{}, errors.New("unexpected or stale verifier response")
	}
	want, err := expectedBatch(expected.candidate)
	if err != nil || !bytes.Equal(r.Ruleset, want) {
		return Approval{}, errors.New("transaction differs from submitted ACL")
	}
	for _, id := range []string{r.Binding, r.Certificate} {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != id {
			return Approval{}, errors.New("invalid proof identifier")
		}
	}
	return Approval{result: r}, nil
}

// Verify executes the trusted checkout directly. A missing report, timeout,
// nonzero exit or inconsistent snapshot cannot produce a usable approval.
func Verify(ctx context.Context, root string, files Files) (Approval, error) {
	before, err := fingerprint(ctx, files)
	if err != nil {
		return Approval{}, err
	}
	for _, path := range []*string{&files.Current, &files.Candidate, &files.Operator} {
		*path, err = filepath.Abs(*path)
		if err != nil {
			return Approval{}, err
		}
	}
	cmd := exec.CommandContext(ctx, "python3", "-BEs", "scripts/prove.py", files.Current,
		files.Candidate, "--operator", files.Operator, "--nft")
	cmd.Dir = root
	// Let the Python supervisor terminate its build group and release its lock.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	data, err := cmd.Output()
	if ctx.Err() != nil {
		return Approval{}, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return Approval{}, &Rejection{exit.ExitCode(), data}
		}
		return Approval{}, err
	}
	a, err := decode(data, before)
	if err != nil {
		return Approval{}, err
	}
	for _, id := range []string{a.result.Binding, a.result.Certificate} {
		proof, err := readRegular(ctx, filepath.Join(root, ".work", id+".antt"), 4<<20)
		if ctx.Err() != nil {
			return Approval{}, ctx.Err()
		}
		if err != nil || digest(proof) != id {
			return Approval{}, errors.New("proof files unavailable or changed")
		}
	}
	return a, nil
}

// Transaction rechecks the live inputs and returns an independent copy.
// Hold the writer lock across this call and the consumer's atomic application.
func (a Approval) Transaction(live Files) ([]byte, error) {
	if a.result.Status != "PASS" || digest(a.result.Ruleset) != a.result.Digest {
		return nil, errors.New("missing or changed approval")
	}
	now, err := fingerprint(context.Background(), live)
	if err != nil {
		return nil, err
	}
	if now.hashes != a.result.Input {
		return nil, errors.New("inputs changed after verification")
	}
	return bytes.Clone(a.result.Ruleset), nil
}
