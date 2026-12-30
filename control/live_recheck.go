// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"errors"
)

var errLiveSnapshotMismatch = errors.New("backend snapshot differs from report")

// RecheckLive repeats a backend decision and returns only PASS or FAIL on a
// complete match. Any error leaves the outcome unknown. Supply the original
// generation and namespace independently of the report. Zero namespace selects
// exact comparison. Even for counter approvals the original listing must match
// byte for byte. Only CounterApproval.Consume may accept a refreshed listing.
func RecheckLive(ctx context.Context, path string, live LiveFiles, namespace uint64, reportPath string, budget int) (string, error) {
	if err := validBudget(budget); err != nil {
		return "", err
	}
	saved, err := readRegular(ctx, reportPath, 4<<20)
	if err != nil {
		return "", err
	}
	want, err := reportObject("backend", saved)
	if err != nil {
		return "", err
	}
	checkout, err := resolveLiveCheckout(path)
	if err != nil {
		return "", err
	}
	root := checkout.root
	if err := confirmLiveReport(ctx, root, live, namespace, want); err != nil {
		return "", err
	}

	// Only compare freshly generated evidence. Neither a grant nor a checked
	// rejection may escape before comparison with the entire saved report.
	g, err := checkLive(ctx, root, live, budget, namespace)
	// Keep the same snapshot diagnostic before, during and after replay.
	if errors.Is(err, errLiveInputsChanged) {
		return "", errLiveSnapshotMismatch
	}
	var fresh []byte
	if err == nil {
		fresh = g.report
	} else {
		var r *Rejection
		if !errors.As(err, &r) || r.Code != 1 {
			return "", err
		}
		fresh = r.Report
	}
	got, err := reportObject("backend", fresh)
	if err != nil || !sameJSON(want, got) {
		return "", errors.New("report differs from fresh backend verification")
	}
	if err := confirmLiveReport(ctx, root, live, namespace, got); err != nil {
		return "", err
	}
	now, err := readRegular(ctx, reportPath, 4<<20)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(saved, now) {
		return "", errors.New("report changed during recheck")
	}
	if err := checkout.check(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return got["status"].(string), nil
}

// Check the mode and all source pins before opening operands and again
// after the proof. Report paths are data and never select files to open.
func confirmLiveReport(ctx context.Context, root string, live LiveFiles, namespace uint64, report object) error {
	rejected := report["status"] == "FAIL"
	schema, comparison := "rattle-nft-approval/v1", ""
	if namespace != 0 {
		schema, comparison = "rattle-nft-approval/v2", "monotone-counters/v1"
	}
	if rejected {
		schema = "rattle-nft-rejection/v1"
		if namespace == 0 {
			comparison = "exact/v1"
		}
	}
	mode, present := report["comparison"]
	if (!rejected && report["status"] != "PASS") || report["schema"] != schema ||
		present != (comparison != "") || (present && mode != comparison) {
		return errors.New("unexpected backend schema, status or comparison")
	}
	proof, _ := report["proof_sha256"].(object)
	binding, _ := proof["binding"].(string)
	certificate, _ := proof["certificate"].(string)
	if len(proof) != 2 || !validProofIDs(binding, certificate) {
		return errors.New("invalid backend proof digests")
	}
	parts, err := components(ctx, root)
	if err != nil {
		return err
	}
	if !sameJSON(report["components"], parts) {
		return errors.New("backend components differ from report")
	}
	if rejected {
		// Rejections also expose the checked policy's model pins at top level.
		hashes := parts["model_sha256"].(map[string]string)
		for _, name := range []string{"Spec", "Coverage", "Input", "PacketSets"} {
			if report[modelKey(name)] != hashes[modelPath("", name)] {
				return errors.New("backend rejection model differs: " + name)
			}
		}
	}

	// Keep the backend limits (4 MiB for running, 1 MiB per policy).
	_, _, state, err := live.capture(ctx)
	if err != nil {
		return err
	}
	if namespace != 0 {
		state["namespace"] = namespace
	}
	if !sameJSON(state, report["snapshot"]) {
		return errLiveSnapshotMismatch
	}
	return nil
}
