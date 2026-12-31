// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A parse failure unwinds a nested document. Never intercept a programming
// error, checker failure or a rejected proof as a positive decision.
type invalidDocument string

func require(ok bool, why string) {
	if !ok {
		panic(invalidDocument(why))
	}
}
func parseError(err *error) {
	if r := recover(); r != nil {
		if x, ok := r.(invalidDocument); ok {
			*err = errors.New(string(x))
			return
		}
		panic(r)
	}
}
func document(data []byte) any {
	if err := checkDocument(data, 32); err != nil {
		panic(invalidDocument(err.Error()))
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	require(d.Decode(&v) == nil, "invalid document")
	return v
}
func fields(v any, required string, optional ...string) object {
	m, ok := v.(object)
	require(ok, "expected object")
	allowed := strings.Fields(required)
	for _, k := range allowed {
		_, ok := m[k]
		require(ok, "missing "+k)
	}
	for _, o := range optional {
		allowed = append(allowed, strings.Fields(o)...)
	}
	for k := range m {
		require(slices.Contains(allowed, k), "unexpected field")
	}
	return m
}
func array(v any) []any { a, ok := v.([]any); require(ok, "expected array"); return a }
func str(v any) string  { s, ok := v.(string); require(ok, "expected string"); return s }
func opt(m object, k, def string) string {
	v, ok := m[k]
	if !ok {
		return def
	}
	return str(v)
}
func integer(v any, low, high int) int {
	n, ok := v.(json.Number)
	x, err := strconv.Atoi(n.String())
	require(ok && err == nil && x >= low && x <= high, "integer out of range")
	return x
}
func pick(v any, choices ...string) int {
	i := slices.Index(choices, str(v))
	require(i >= 0, "unsupported value")
	return i
}
func format(pattern string, args ...any) string { return fmt.Sprintf(pattern, args...) }
func list(xs []string) string                   { return strings.Join(append(slices.Clone(xs), "[]"), " ∷ ") }
func equalities(a, b string, suffixes ...string) string {
	var out strings.Builder
	for _, suffix := range suffixes {
		fmt.Fprintf(&out, "pub bound%s : %s%s ≡ %s%s\nbound%s = refl\n", suffix, a, suffix, b, suffix, suffix)
	}
	return out.String()
}

type documents map[string][]byte

func (d documents) hashes() map[string]string {
	m := map[string]string{}
	for k, data := range d {
		m[k] = digest(data)
	}
	return m
}
func (d documents) hashList(keys ...string) string {
	var l []string
	for _, k := range keys {
		l = append(l, strconv.Quote(digest(d[k])))
	}
	return list(l)
}

type proposal struct {
	report         object
	claim, binding string
	deps           []string
}

// Use the same dependencies to construct a proof and to reject stale
// reports before rebuilding it. The checker always includes Coverage.
var analysisDeps = map[string][]string{
	"measure":         {"Input", "Measure"},
	"profile-measure": {"Network", "Interfaces", "Profile", "Measure", "Mixed", "ProfileMeasure"},
	"profile":         {"Network", "Interfaces", "Profile"},
	"tracking":        {"Network", "Interfaces", "Profile", "Tracking"},
	"execution":       {"Network", "Interfaces", "Profile", "Execution"},
	"translation":     {"Network", "Interfaces", "Profile", "Translation"},
	"routing":         {"Network", "Interfaces", "Profile", "Routing"},
	"forwarding":      {"Network", "Interfaces", "Profile", "Tracking", "Routing", "Translation", "Forwarding"},
}

func checkOtherModels(ctx context.Context, root, mode string, report object) error {
	deps, ok := analysisDeps[mode]
	if !ok {
		return errors.New("unsupported recheck mode")
	}
	names := append([]string{"Coverage"}, deps...)
	pins := make(map[string]string, len(names))
	for _, name := range names {
		key := modelKey(name)
		pin, _ := report[key].(string)
		if !validProofIDs(pin) {
			return errors.New("missing or invalid proof model digest: " + name)
		}
		pins[key] = pin
	}
	return requireModels(ctx, root, pins, names...)
}

func (p proposal) check(ctx context.Context, root string, d documents) (object, error) {
	ids, err := checkModel(ctx, root, []byte(p.claim), []byte(p.binding), p.deps...)
	if err != nil {
		return nil, err
	}
	return p.finish(ctx, d, ids)
}

// The checker may finish just as its caller cancels. Never pair a
// cancelled operation with a usable report, including measured counts.
func (p proposal) finish(ctx context.Context, d documents, ids proofIDs) (object, error) {
	result := p.report
	result["certificate"] = ".work/" + ids.certificate + ".antt"
	result["binding"] = ".work/" + ids.binding + ".antt"
	result["input_sha256"] = d.hashes()
	for key, v := range ids.components {
		result[key] = v
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
func failed(bad bool) string {
	if bad {
		return "FAIL"
	}
	return "PASS"
}

var modelFiles = map[string][]string{
	"forwarding":      {"current", "candidate", "operator", "bindings", "routes", "pin"},
	"execution":       {"snapshot", "query"},
	"routing":         {"current", "candidate", "operator", "routes", "query"},
	"translation":     {"current", "candidate", "operator", "bindings"},
	"replay":          {"current", "candidate", "operator", "report"},
	"profile-measure": {"current", "candidate", "operator"},
	"profile":         {"current", "candidate", "operator"},
	"tracking":        {"current", "candidate", "operator"},
}

func readDocuments(ctx context.Context, mode string, paths []string) (documents, error) {
	keys, ok := modelFiles[mode]
	if !ok || len(paths) != len(keys) {
		return nil, fmt.Errorf("invalid model or arguments for %q, expected %v", mode, keys)
	}
	d := documents{}
	for i, path := range paths {
		b, err := readRegular(ctx, path, 1<<20)
		if err != nil {
			return nil, err
		}
		d[keys[i]] = b
	}
	return d, nil
}

// Inspect checks one offline model. A report cannot authorize a transaction.
func Inspect(ctx context.Context, root, mode string, paths []string, budget int) (object, error) {
	if err := validBudget(budget); err != nil {
		return nil, err
	}
	d, err := readDocuments(ctx, mode, paths)
	if err != nil {
		return nil, err
	}
	p, err := generate(ctx, mode, d, budget)
	if err != nil {
		return nil, err
	}
	// A replay report is evidence about the same three inputs. Its own
	// bytes must not become a fourth policy digest on the next replay.
	if mode == "replay" {
		prior := d["report"]
		delete(d, "report")
		// Replay already validated the JSON. Reject an outdated core
		// before building and compare all pins against the fresh check.
		var report object
		if err := json.Unmarshal(prior, &report); err != nil {
			return nil, err
		}
		if err := checkAnalysisModels(ctx, root, "profile", report); err != nil {
			return nil, err
		}
		out, err := p.check(ctx, root, d)
		if err != nil {
			return nil, err
		}
		for _, name := range append([]string{"Spec", "Coverage"}, p.deps...) {
			key := modelKey(name)
			if v, ok := report[key]; !ok || v != out[key] {
				return nil, errors.New("stale model digest")
			}
		}
		return out, nil
	}
	return p.check(ctx, root, d)
}
func generate(ctx context.Context, mode string, d documents, budget int) (p proposal, err error) {
	defer parseError(&err)
	if err = validBudget(budget); err != nil {
		return p, err
	}
	if (mode == "forwarding" || mode == "execution" || mode == "routing" || mode == "translation") && budget != DefaultBudget {
		return p, errors.New("this model uses fixed structural limits")
	}
	switch mode {
	case "forwarding":
		return forwardingProposal(d), nil
	case "execution":
		return executionProposal(d), nil
	case "routing":
		return routeProposal(d), nil
	case "translation":
		return natProposal(d), nil
	case "replay":
		return profileProposal(ctx, documents{"current": d["current"], "candidate": d["candidate"], "operator": d["operator"]}, false, budget, d["report"]), nil
	case "profile-measure":
		return profileMeasurement(ctx, d, budget), nil
	case "profile", "tracking":
		return profileProposal(ctx, d, mode == "tracking", budget, nil), nil
	default:
		return p, errors.New("unknown model")
	}
}
