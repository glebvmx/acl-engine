// SPDX-License-Identifier: Apache-2.0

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

	"syscall"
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

const proofSchema = "rattle-acl-engine/v2"

type proofModels struct {
	Coverage string `json:"coverage_sha256"`
	Model    string `json:"input_model_sha256"`
	Sets     string `json:"packet_sets_sha256"`
}

// Analytical reports expose the same model fields as verify. Translate the
// public packet_sets_sha256 spelling to the checker's module key here.
func (p proofModels) requireCurrent(ctx context.Context, root, spec string, removal *string) error {
	names := []string{"Coverage", "Input", "PacketSets", "Spec"}
	pins := map[string]string{
		modelKey("Coverage"):   p.Coverage,
		modelKey("Input"):      p.Model,
		modelKey("PacketSets"): p.Sets,
		modelKey("Spec"):       spec,
	}
	if removal != nil {
		names = append(names, "Removal")
		pins[modelKey("Removal")] = *removal
	}
	for _, name := range names {
		if !validProofIDs(pins[modelKey(name)]) {
			return errors.New("missing or invalid proof model digest: " + name)
		}
	}
	return requireModels(ctx, root, pins, names...)
}

// Approval is bound to immutable bytes from one successful local verifier run.
type Approval struct {
	result receipt
	models proofModels
	spec   string
}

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
	if !validProofIDs(r.Binding, r.Certificate) {
		return Approval{}, errors.New("invalid proof identifier")
	}
	return Approval{result: r}, nil
}

func validProofIDs(ids ...string) bool {
	for _, id := range ids {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != id {
			return false
		}
	}
	return true
}

// Verify uses the same default work budget as the verifier CLI.
func Verify(ctx context.Context, root string, files Files) (Approval, error) {
	return VerifyWithBudget(ctx, root, files, DefaultBudget)
}

// VerifyWithBudget snapshots all three documents exactly once, checks an
// AnTT certificate and its binding, then compares two nftables projections.
func VerifyWithBudget(ctx context.Context, root string, files Files, budget int) (Approval, error) {
	engine, err := NewEngine(ctx, files, budget)
	if err != nil {
		return Approval{}, err
	}
	return engine.Verify(ctx, root)
}

func verifySnapshot(ctx context.Context, root string, before snapshot, budget int) (Approval, error) {
	all, hits, ids, err := certify(ctx, root, before, budget, false)
	if err != nil {
		return Approval{}, inconclusive(ctx, err)
	}
	if len(hits) > 0 {
		body, err := json.Marshal(object{
			"binding": ".work/" + ids.binding + ".antt", "certificate": ".work/" + ids.certificate + ".antt",
			"binding_sha256": ids.binding, "certificate_sha256": ids.certificate, "schema": proofSchema,
			"coverage_sha256": ids.coverage, "input_model_sha256": ids.model, "input_sha256": before.hashes,
			"packet_sets_sha256": ids.sets, "spec_sha256": ids.components[modelKey("Spec")], "status": "FAIL", "violations": hits,
		})
		if err != nil {
			return Approval{}, err
		}
		return Approval{}, rejection(1, append(body, '\n'), before.hashes)
	}
	tx, err := render(all[1])
	if err != nil {
		return Approval{}, err
	}
	wire, err := json.Marshal(receipt{Binding: ids.binding, Certificate: ids.certificate, Input: before.hashes,
		Ruleset: tx, Digest: digest(tx), Schema: "rattle-acl-engine/v1", Status: "PASS"})
	if err != nil {
		return Approval{}, err
	}
	a, err := decode(append(wire, '\n'), before)
	if err != nil {
		return Approval{}, err
	}
	if err = ctx.Err(); err != nil {
		return Approval{}, err
	}
	a.models = proofModels{Coverage: ids.coverage, Model: ids.model, Sets: ids.sets}
	a.spec = ids.components[modelKey("Spec")]
	return a, nil
}

func inconclusive(ctx context.Context, reason error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	data, err := json.Marshal(object{"reason": reason.Error(), "status": "UNKNOWN"})
	if err != nil {
		return err
	}
	return rejection(2, data, inputs{})
}
func certify(ctx context.Context, root string, s snapshot, budget int, equiv bool) (policies, map[string]Witness, proofIDs, error) {
	all, err := parsePolicies(s, equiv)
	if err != nil {
		return policies{}, nil, proofIDs{}, err
	}
	hits, trees, err := propose(ctx, all, budget, equiv)
	if err != nil {
		return policies{}, nil, proofIDs{}, err
	}
	binding, err := bindingTerm(s, hits, equiv)
	if err != nil {
		return policies{}, nil, proofIDs{}, err
	}
	term := certificateTerm(all, hits, trees)
	ids, err := checkTerms(ctx, root, term, binding)
	if err != nil {
		return policies{}, nil, proofIDs{}, err
	}
	return all, hits, ids, ctx.Err()
}

const equivalenceSchema = "ipv4-equivalence/v2"

// Equivalence reports equality of permit sets. Coverage, Model and Sets
// identify the checked Coverage, Input and PacketSets modules respectively.
// Spec identifies the imported core specification. This report cannot authorize a batch.
type Equivalence struct {
	proofModels
	Spec        string             `json:"spec_sha256"`
	Schema      string             `json:"schema"`
	Status      string             `json:"status"`
	Changes     map[string]Witness `json:"changes"`
	Certificate string             `json:"certificate_sha256"`
	Binding     string             `json:"binding_sha256"`
	Current     string             `json:"current_sha256"`
	Candidate   string             `json:"candidate_sha256"`
}

func CheckEquivalent(ctx context.Context, root, current, candidate string, budget int) (Equivalence, error) {
	if err := validBudget(budget); err != nil {
		return Equivalence{}, err
	}
	var s snapshot
	var err error
	s.current, err = readRegular(ctx, current, 1<<20)
	if err != nil {
		return Equivalence{}, err
	}
	s.candidate, err = readRegular(ctx, candidate, 1<<20)
	if err != nil {
		return Equivalence{}, err
	}
	_, hits, ids, err := certify(ctx, root, s, budget, true)
	if err != nil {
		return Equivalence{}, inconclusive(ctx, err)
	}
	return equivalenceResult(s, hits, ids)
}

func equivalenceResult(s snapshot, hits map[string]Witness, ids proofIDs) (Equivalence, error) {
	result := Equivalence{
		proofModels: proofModels{Coverage: ids.coverage, Model: ids.model, Sets: ids.sets},
		Spec:        ids.components[modelKey("Spec")], Schema: equivalenceSchema, Status: "EQUIVALENT", Changes: map[string]Witness{},
		Certificate: ids.certificate, Binding: ids.binding,
		Current: digest(s.current), Candidate: digest(s.candidate),
	}
	for name, w := range hits {
		direction, ok := map[string]string{"unauthorized": "added", "missing_management": "removed"}[name]
		if !ok {
			return Equivalence{}, errors.New("unexpected equivalence witness")
		}
		result.Status = "DIFFERENT"
		result.Changes[direction] = w
	}
	return result, nil
}

// Receipt returns the original v1 envelope for legacy readers. Use ReceiptV2
// for model provenance and Recheck.
// Consumers must still use Transaction with the current files under a lock.
func (a Approval) Receipt() ([]byte, error) {
	if a.result.Status != "PASS" || digest(a.result.Ruleset) != a.result.Digest {
		return nil, errors.New("invalid approval")
	}
	return json.Marshal(a.result)
}

// ReceiptV2 includes the digests of the core specification and three models.
// As with Receipt, serialized evidence cannot authorize a transaction.
func (a Approval) ReceiptV2() ([]byte, error) {
	if a.result.Status != "PASS" || digest(a.result.Ruleset) != a.result.Digest ||
		!validProofIDs(a.models.Coverage, a.models.Model, a.models.Sets, a.spec) {
		return nil, errors.New("invalid approval or missing model digests")
	}
	a.result.Schema = proofSchema
	return json.Marshal(struct {
		receipt
		proofModels
		Spec string `json:"spec_sha256"`
	}{a.result, a.models, a.spec})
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
	// all input and proof hashes. This also rejects duplicates and extra fields.
	var report struct {
		Binding       string         `json:"binding"`
		BindingID     string         `json:"binding_sha256"`
		Certificate   string         `json:"certificate"`
		CertificateID string         `json:"certificate_sha256"`
		Coverage      string         `json:"coverage_sha256"`
		Model         string         `json:"input_model_sha256"`
		Input         inputs         `json:"input_sha256"`
		Sets          string         `json:"packet_sets_sha256"`
		Schema        string         `json:"schema"`
		Spec          string         `json:"spec_sha256"`
		Status        string         `json:"status"`
		Violations    map[string]any `json:"violations"`
	}
	if code != 1 || json.Unmarshal(data, &report) != nil || report.Status != "FAIL" ||
		report.Schema != proofSchema || report.Input != expected || len(report.Violations) == 0 ||
		!validProofIDs(report.BindingID, report.CertificateID, report.Coverage, report.Model, report.Sets, report.Spec) ||
		report.Binding != ".work/"+report.BindingID+".antt" || report.Certificate != ".work/"+report.CertificateID+".antt" {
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
