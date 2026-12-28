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
	"strconv"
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
	hashes                       inputs
	current, candidate, operator []byte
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
	docs := []*[]byte{&s.current, &s.candidate, &s.operator}
	for i, path := range paths {
		data, err := readRegular(ctx, path, 1<<20)
		if err != nil {
			return snapshot{}, err
		}
		*docs[i] = data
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

// Verify uses the same default work budget as the verifier CLI.
func Verify(ctx context.Context, root string, files Files) (Approval, error) {
	return VerifyWithBudget(ctx, root, files, 1_000_000)
}

// VerifyWithBudget runs the trusted local verifier on the exact bytes hashed
// here. The operator controls the work limit and the revision of the input set.
func VerifyWithBudget(ctx context.Context, root string, files Files, budget int) (Approval, error) {
	if budget < 1 || budget > 10_000_000 {
		return Approval{}, errors.New("verification budget must be in 1..10000000")
	}
	before, err := fingerprint(ctx, files)
	if err != nil {
		return Approval{}, err
	}
	body, err := json.Marshal(map[string][]byte{
		"current": before.current, "candidate": before.candidate, "operator": before.operator,
	})
	if err != nil {
		return Approval{}, err
	}
	cmd := exec.CommandContext(ctx, "python3", "-BEs", "scripts/prove.py",
		"--snapshot", "--nft", "--budget", strconv.Itoa(budget))
	cmd.Stdin = bytes.NewReader(body)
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
			return Approval{}, rejection(exit.ExitCode(), data, before.hashes)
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

// A FAIL describes a specific checked input. UNKNOWN may precede input
// validation and has no witness. Never forward arbitrary process output.
func rejection(code int, data []byte, expected inputs) error {
	bad := errors.New("inconsistent verifier diagnostic")
	if len(data) > 4<<20 {
		return bad
	}
	if code == 2 {
		var unknown struct {
			Reason string `json:"reason"`
			Status string `json:"status"`
		}
		if json.Unmarshal(data, &unknown) != nil || unknown.Status != "UNKNOWN" || unknown.Reason == "" {
			return bad
		}
		// Return only the reason. No proof, witness or transaction can be reused.
		body, err := json.Marshal(unknown)
		if err != nil {
			return bad
		}
		return &Rejection{code, append(body, '\n')}
	}
	// Require the canonical report, including exact key spellings and
	// all three hashes. This also rejects duplicates and extra fields.
	var report struct {
		Binding     string         `json:"binding"`
		Certificate string         `json:"certificate"`
		Coverage    string         `json:"coverage_sha256"`
		Model       string         `json:"input_model_sha256"`
		Input       inputs         `json:"input_sha256"`
		Sets        string         `json:"packet_sets_sha256"`
		Status      string         `json:"status"`
		Violations  map[string]any `json:"violations"`
	}
	if code != 1 || json.Unmarshal(data, &report) != nil || report.Status != "FAIL" ||
		report.Input != expected || len(report.Violations) == 0 {
		return bad
	}
	canonical, err := json.Marshal(report)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return bad
	}
	return &Rejection{code, data}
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
