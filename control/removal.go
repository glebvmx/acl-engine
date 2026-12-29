// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
)

const removalSchema = "ipv4-removal/v2"

// Removal reports the tested proposal, including a counterexample on
// DIFFERENT. Final is the compared ACL, even when a deletion is unsafe.
// Only Recommend returns a checked suggestion. Neither is an Approval.
type Removal struct {
	Equivalence
	RemovalModel string          `json:"removal_sha256"`
	Removed      []int           `json:"removed"`
	OldToNew     []*int          `json:"old_to_new"`
	Final        json.RawMessage `json:"final"`

	root, checked string
}

func sortedPositions(positions []int, size int) ([]int, error) {
	if len(positions) == 0 || len(positions) > size {
		return nil, errors.New("invalid removal count")
	}
	order := slices.Clone(positions)
	slices.Sort(order)
	for i, pos := range order {
		if pos < 0 || pos >= size || i > 0 && pos == order[i-1] {
			return nil, errors.New("duplicate or invalid removal index")
		}
	}
	return order, nil
}

func selectSurvivors(data []byte, positions []int) (Removal, error) {
	if err := checkJSON(data); err != nil {
		return Removal{}, err
	}
	var rows []json.RawMessage
	if json.Unmarshal(data, &rows) != nil || len(rows) > MaxRules {
		return Removal{}, errors.New("invalid original ACL")
	}
	order, err := sortedPositions(positions, len(rows))
	if err != nil {
		return Removal{}, err
	}
	r := Removal{Removed: order, OldToNew: make([]*int, len(rows))}
	kept := make([]json.RawMessage, 0, len(rows)-len(order))
	next := 0
	for old, row := range rows {
		if next < len(order) && old == order[next] {
			next++
			continue
		}
		index := len(kept)
		r.OldToNew[old] = &index
		kept = append(kept, row)
	}
	r.Final, err = json.Marshal(kept)
	return r, err
}

// Add an independent exact edit check to the same binding that proves or
// refutes permit-set equality. The two claims share the submitted documents.
func attachRemoval(link []byte, r Removal) []byte {
	var tail, mapping []string
	for _, i := range r.Removed[1:] {
		tail = append(tail, strconv.Itoa(i))
	}
	for _, pos := range r.OldToNew {
		item := "none"
		if pos != nil {
			item = "some " + strconv.Itoa(*pos)
		}
		mapping = append(mapping, item)
	}
	return []byte("from Rattle.check_acl.crate.proofs.Removal use Exact\n" + string(link) +
		format("\npub exact_removal : Exact submitted %d (%s) (%s)\nexact_removal = refl\n",
			r.Removed[0], list(tail), list(mapping)))
}

// CheckRemoval compares one ACL to the ordered subsequence left after
// removing the given zero-based original positions. No policy file is written.
func CheckRemoval(ctx context.Context, root, current string, positions []int, budget int) (Removal, error) {
	if err := validBudget(budget); err != nil {
		return Removal{}, err
	}
	data, err := readRegular(ctx, current, 1<<20)
	if err != nil {
		return Removal{}, err
	}
	r, err := selectSurvivors(data, positions)
	if err != nil {
		return Removal{}, err
	}
	cost := work{ctx, budget}
	if err = cost.spend(len(r.OldToNew) + len(r.Removed)); err != nil {
		return Removal{}, inconclusive(ctx, err)
	}
	s := snapshot{current: data, candidate: r.Final}
	all, err := parsePolicies(s, true)
	if err != nil {
		return Removal{}, err
	}
	hits, trees, err := propose(ctx, all, cost.left, true)
	if err != nil {
		return Removal{}, inconclusive(ctx, err)
	}
	link, err := bindingTerm(s, hits, true)
	if err != nil {
		return Removal{}, err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return Removal{}, err
	}
	ids, err := checkModel(ctx, root, certificateTerm(all, hits, trees), attachRemoval(link, r), "Input", "PacketSets", "Removal")
	if err != nil {
		return Removal{}, inconclusive(ctx, err)
	}
	r.Equivalence, err = equivalenceResult(s, hits, ids)
	if err != nil {
		return Removal{}, err
	}
	r.Schema = removalSchema
	r.RemovalModel = ids.components[modelKey("Removal")]
	if r.Status == "EQUIVALENT" {
		report, err := json.Marshal(r)
		if err != nil {
			return Removal{}, err
		}
		r.root, r.checked = root, digest(report)
	}
	if err := ctx.Err(); err != nil {
		return Removal{}, err
	}
	return r, nil
}

// Recommend checks the original bytes, requested set, report, stored evidence
// and model files again. Serialized reports cannot make recommendations. An operator
// still has to verify the proposed policy against the live constraints.
func (r Removal) Recommend(ctx context.Context, current string, positions []int) ([]byte, error) {
	if r.checked == "" || r.Status != "EQUIVALENT" {
		return nil, errors.New("no checked removal")
	}
	order, err := sortedPositions(positions, len(r.OldToNew))
	if err != nil || !slices.Equal(order, r.Removed) {
		return nil, errors.New("changed removal set")
	}
	// Validate and return the same private bytes, including across callbacks.
	r.Final = bytes.Clone(r.Final)
	report, err := json.Marshal(r)
	if err != nil || digest(report) != r.checked || digest(r.Final) != r.Candidate {
		return nil, errors.New("changed removal report")
	}
	now, err := readRegular(ctx, current, 1<<20)
	if err != nil {
		return nil, err
	}
	if digest(now) != r.Current {
		return nil, errors.New("stale removal")
	}
	if err := evidenceOK(ctx, r.root, proofIDs{binding: r.Binding, certificate: r.Certificate}); err != nil {
		return nil, err
	}
	if err := r.proofModels.requireCurrent(ctx, r.root, &r.RemovalModel); err != nil {
		return nil, err
	}
	return r.Final, nil
}
