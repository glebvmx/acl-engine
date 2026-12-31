// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

// Recheck independently repeats a saved decision on the supplied inputs.
// Report paths inside JSON are data, never file names to open. A successful
// comparison returns only the reproduced status, never an approval.
// Specify the original operands in CLI order, including the zero-based
// position for shadow or the set of original positions for remove.
func Recheck(ctx context.Context, root, mode string, paths []string, report string, budget int) (string, error) {
	if err := validBudget(budget); err != nil {
		return "", err
	}
	data, err := readRegular(ctx, report, 4<<20)
	if err != nil {
		return "", err
	}
	want, err := reportObject(mode, data)
	if err != nil {
		return "", err
	}
	if err := checkAnalysisModels(ctx, root, mode, want); err != nil {
		return "", err
	}
	paths = slices.Clone(paths)
	var fresh []byte
	switch mode {
	case "measure":
		if len(paths) != 3 {
			return "", errors.New("expected current, candidate and operator")
		}
		engine, e := NewEngine(ctx, Files{paths[0], paths[1], paths[2]}, budget)
		if e != nil {
			return "", e
		}
		result, e := engine.Measure(ctx, root)
		if e != nil {
			return "", e
		}
		fresh, err = json.Marshal(result)
	case "verify":
		if len(paths) != 3 {
			return "", errors.New("expected current, candidate and operator")
		}
		a, e := VerifyWithBudget(ctx, root, Files{paths[0], paths[1], paths[2]}, budget)
		if e == nil {
			fresh, err = a.ReceiptV2()
		} else {
			var r *Rejection
			if !errors.As(e, &r) || r.Code != 1 {
				return "", e
			}
			fresh = r.Report
		}
	case "equivalent":
		if len(paths) != 2 {
			return "", errors.New("expected current and candidate")
		}
		result, e := CheckEquivalent(ctx, root, paths[0], paths[1], budget)
		if e != nil {
			return "", e
		}
		fresh, err = json.Marshal(result)
	case "shadows":
		if len(paths) != 1 {
			return "", errors.New("expected one ACL")
		}
		result, e := CheckShadows(ctx, root, paths[0], budget)
		if e != nil {
			return "", e
		}
		fresh, err = json.Marshal(result)
	case "shadow", "remove":
		if len(paths) < 2 || len(paths) > MaxRules+1 || mode == "shadow" && len(paths) != 2 {
			return "", errors.New("expected one ACL and original positions")
		}
		positions := make([]int, len(paths)-1)
		for i, arg := range paths[1:] {
			index, e := strconv.Atoi(arg)
			if e != nil || index < 0 || index >= MaxRules {
				return "", errors.New("invalid rule index")
			}
			positions[i] = index
		}
		paths = paths[:1]
		if mode == "shadow" {
			result, e := CheckShadow(ctx, root, paths[0], positions[0], budget)
			if e != nil {
				return "", e
			}
			fresh, err = json.Marshal(result)
		} else {
			result, e := CheckRemoval(ctx, root, paths[0], positions, budget)
			if e != nil {
				return "", e
			}
			fresh, err = json.Marshal(result)
		}
	case "profile-measure", "profile", "execution", "tracking", "translation", "routing", "forwarding":
		result, e := Inspect(ctx, root, mode, paths, budget)
		if e != nil {
			return "", e
		}
		fresh, err = json.Marshal(result)
	default:
		return "", errors.New("unsupported recheck mode")
	}
	if err != nil {
		return "", err
	}
	got, err := reportObject(mode, fresh)
	if err != nil || !sameJSON(want, got) {
		return "", errors.New("report differs from fresh verification")
	}
	pins := got["input_sha256"]
	switch mode {
	case "equivalent":
		pins = object{"current": got["current_sha256"], "candidate": got["candidate_sha256"]}
	case "remove":
		// The candidate is computed from the original and deletion set.
		pins = object{"current": got["current_sha256"]}
	}
	if err := confirmRecheck(ctx, mode, paths, pins, report, data); err != nil {
		return "", err
	}
	if err := checkAnalysisModels(ctx, root, mode, got); err != nil {
		return "", err
	}
	if mode == "profile-measure" || mode == "measure" || mode == "shadows" {
		return "MATCH", nil
	}
	return got["status"].(string), nil
}

func checkReportSpec(ctx context.Context, root string, report object) error {
	spec, _ := report["spec_sha256"].(string)
	if !validProofIDs(spec) {
		return errors.New("missing or invalid proof model digest: Spec")
	}
	return requireModels(ctx, root, map[string]string{"spec_sha256": spec}, "Spec")
}

// Reject stale models before building. Compare the checked snapshot once
// more after the proof to catch persistent changes during the build.
func checkAnalysisModels(ctx context.Context, root, mode string, report object) error {
	if mode != "verify" && mode != "equivalent" && mode != "remove" {
		if err := checkReportSpec(ctx, root, report); err != nil {
			return err
		}
		if mode == "shadow" || mode == "shadows" {
			return checkShadowModels(ctx, root, mode, report)
		}
		return checkOtherModels(ctx, root, mode, report)
	}
	spec, _ := report["spec_sha256"].(string)
	var models proofModels
	models.Coverage, _ = report["coverage_sha256"].(string)
	models.Model, _ = report["input_model_sha256"].(string)
	models.Sets, _ = report["packet_sets_sha256"].(string)
	if mode == "remove" {
		removal, _ := report["removal_sha256"].(string)
		return models.requireCurrent(ctx, root, spec, &removal)
	}
	return models.requireCurrent(ctx, root, spec, nil)
}

// A proof can take seconds. Detect persistent drift before returning its
// result. The caller still owns the lock across all reads and subsequent use.
func confirmRecheck(ctx context.Context, mode string, paths []string, pins any, report string, saved []byte) error {
	keys := modelFiles[mode]
	switch mode {
	case "verify", "measure":
		keys = []string{"current", "candidate", "operator"}
	case "equivalent":
		keys = []string{"current", "candidate"}
	case "remove":
		keys = []string{"current"}
	case "shadow", "shadows":
		keys = []string{"acl"}
	}
	if len(keys) == 0 || len(keys) != len(paths) {
		return errors.New("invalid recheck inputs")
	}
	actual := make(map[string]string, len(keys))
	for i, key := range keys {
		raw, err := readRegular(ctx, paths[i], 1<<20)
		if err != nil {
			return err
		}
		actual[key] = digest(raw)
	}
	if !sameJSON(pins, actual) {
		return errors.New("inputs changed during recheck")
	}
	now, err := readRegular(ctx, report, 4<<20)
	if err != nil {
		return err
	}
	if !bytes.Equal(saved, now) {
		return errors.New("report changed during recheck")
	}
	return ctx.Err()
}

func reportObject(mode string, data []byte) (object, error) {
	if err := sizedDocument(data, 32, 4<<20); err != nil {
		return nil, err
	}
	var m object
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	switch mode {
	case "profile-measure":
		if _, status := m["status"]; status || m["schema"] != profileVolumes {
			return nil, errors.New("expected a profile measurement without a verdict")
		}
		return m, nil
	case "measure":
		if _, status := m["status"]; status || m["schema"] != "ipv4-volumes/v1" {
			return nil, errors.New("expected an IPv4 measurement without a verdict")
		}
		return m, nil
	case "shadows":
		if _, status := m["status"]; status || m["schema"] != "ipv4-shadows/v1" {
			return nil, errors.New("expected a complete shadow report")
		}
		return m, nil
	case "verify":
		if m["schema"] != proofSchema {
			return nil, errors.New("verify recheck requires a v2 receipt with model digests")
		}
		if m["status"] == "PASS" || m["status"] == "FAIL" {
			return m, nil
		}
	case "equivalent", "remove":
		schema := equivalenceSchema
		if mode == "remove" {
			schema = removalSchema
		}
		if m["schema"] != schema {
			return nil, errors.New("recheck requires " + schema + ", rerun " + mode + " on the original inputs")
		}
		if m["status"] == "EQUIVALENT" || m["status"] == "DIFFERENT" {
			return m, nil
		}
	case "shadow":
		switch m["status"] {
		case "NONE", "PARTIAL", "FULL":
			return m, nil
		}
	default:
		switch m["status"] {
		case "PASS", "FAIL", "MATCH":
			return m, nil
		}
	}
	return nil, errors.New("expected a conclusive report")
}
