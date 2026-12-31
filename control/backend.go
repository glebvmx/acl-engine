// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
)

const ProfileID = "nft-input-ipv4/v1"
const profilePin = "143f02328f60b52f39056dd16b89e4e9b9d9bb4d7ed015a8422204b696bb665e"

var backendModules = []string{"Network", "Interfaces", "Profile", "Execution", "Backend", "Input", "PacketSets"}

func unsigned(v any) uint64 {
	x, ok := v.(json.Number)
	n, e := strconv.ParseUint(x.String(), 10, 64)
	require(ok && e == nil, "expected unsigned kernel value")
	return n
}
func nftOperand(expr any, proto, key string) any {
	m := fields(fields(expr, "match")["match"], "op left right")
	l := fields(fields(m["left"], "payload")["payload"], "protocol field")
	require(m["op"] == "==" && l["protocol"] == proto && l["field"] == key, "unexpected nftables predicate")
	return m["right"]
}
func nftBlock(value any) interval {
	length := 32
	if _, ok := value.(string); !ok {
		p := fields(fields(value, "prefix")["prefix"], "addr len")
		length = integer(p["len"], 0, 32)
		value = p["addr"]
	}
	ip := parseAddr(value)
	require(ip.Is4(), "expected IPv4")
	x, err := block(ip.String() + "/" + strconv.Itoa(length))
	require(err == nil && address(x.lo) == ip.String(), "noncanonical network")
	return x
}
func nftPorts(val any) interval {
	if _, ok := val.(json.Number); ok {
		n := integer(val, 0, 65535)
		return interval{uint64(n), uint64(n + 1)}
	}
	x := portSpan(fields(val, "range")["range"])
	return interval{x.lo.Uint64(), x.end.Uint64()}
}

// Decode just the supported nftables grammar. Rebuild and compare the whole
// transaction, including the guard, terminator, order and every field.
func decodeTable(data []byte, listing bool) (rules []rule, err error) {
	defer parseError(&err)
	if err = sizedDocument(data, 32, 4<<20); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err = dec.Decode(&doc); err != nil {
		return nil, err
	}
	rows := array(fields(doc, "nftables")["nftables"])
	require(len(rows) >= 5 && len(rows) <= MaxRules+5, "unsupported table size")
	if listing {
		meta := fields(fields(rows[0], "metainfo")["metainfo"], "version release_name json_schema_version")
		str(meta["version"])
		str(meta["release_name"])
		integer(meta["json_schema_version"], 1, 1)
		handles := map[uint64]bool{}
		rows[0] = object{"destroy": object{"table": object{"family": "ip", "name": "rattle_acl"}}}
		for i := 1; i < len(rows); i++ {
			k := "rule"
			if i == 1 {
				k = "table"
			} else if i == 2 {
				k = "chain"
			}
			m := fields(rows[i], k)
			b, ok := m[k].(object)
			require(ok, "invalid entity")
			handle := unsigned(b["handle"])
			if i >= 2 {
				require(handle > 0 && !handles[handle], "invalid or duplicate handle")
				handles[handle] = true
			}
			delete(b, "handle")
			if k == "rule" {
				for _, expr := range array(b["expr"]) {
					obj, ok := expr.(object)
					require(ok, "invalid expression")
					if val, exists := obj["counter"]; exists {
						c := fields(val, "bytes packets")
						unsigned(c["bytes"])
						unsigned(c["packets"])
						obj["counter"] = nil
					}
				}
			}
			rows[i] = object{"add": m}
		}
	}
	for idx, row := range rows[4 : len(rows)-1] {
		m := fields(fields(row, "add")["add"], "rule")
		expr := array(fields(m["rule"], "family table chain expr")["expr"])
		require(len(expr) == 5 || len(expr) == 6, "unsupported expression count")
		r := rule{index: idx, protocol: "icmp", bounds: domain("icmp")}
		r.bounds[0] = nftBlock(nftOperand(expr[0], "ip", "saddr"))
		r.bounds[1] = nftBlock(nftOperand(expr[1], "ip", "daddr"))
		if len(expr) == 5 {
			integer(nftOperand(expr[2], "ip", "protocol"), 1, 1)
		} else {
			match := fields(fields(expr[2], "match")["match"], "op left right")
			payload := fields(fields(match["left"], "payload")["payload"], "protocol field")
			r.protocol = str(payload["protocol"])
			pick(r.protocol, "tcp", "udp")
			r.bounds[2] = nftPorts(nftOperand(expr[2], r.protocol, "sport"))
			r.bounds[3] = nftPorts(nftOperand(expr[3], r.protocol, "dport"))
		}
		r.permit = sameJSON(expr[len(expr)-1], object{"accept": nil})
		rules = append(rules, r)
	}
	want, err := render(rules)
	if err != nil {
		return nil, err
	}
	if listing {
		b, e := canonical(doc)
		if e != nil {
			return nil, e
		}
		require(bytes.Equal(want, b), "unsupported kernel listing")
	} else {
		require(bytes.Equal(want, data), "unsupported transaction")
	}
	return rules, nil
}
func canonical(x any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(x); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CheckReadback compares a complete numeric nft listing with a checked batch.
func CheckReadback(batch, listing []byte) error {
	expected, e := decodeTable(batch, false)
	if e != nil {
		return e
	}
	live, e := decodeTable(listing, true)
	if e != nil {
		return e
	}
	if !slices.Equal(expected, live) {
		return errors.New("kernel readback differs from transaction")
	}
	return nil
}

func attachBackend(link []byte, old, next []rule) []byte {
	s := `from Rattle.check_acl.crate.proofs.Backend use transaction, Corresponds, correct, SameEvent, correct_event, compose, SafeChange
from Rattle.rattle_net_acl.specs use Rule
from std.List use List
from std.Bool use true, false
from std.Path use ◌≡◌
` + string(link)
	for j, rs := range [][]rule{old, next} {
		k := names[j]
		s += format(`
abbrev pub decoded_%[1]s : List Rule
decoded_%[1]s = %[2]s
pub equal_%[1]s : decoded_%[1]s ≡ (normalized submitted).%[1]s
equal_%[1]s = refl
pub lower_%[1]s : Corresponds (normalized submitted).%[1]s (transaction decoded_%[1]s)
lower_%[1]s = correct decoded_%[1]s
pub event_%[1]s : SameEvent (normalized submitted).%[1]s (transaction decoded_%[1]s)
event_%[1]s = correct_event decoded_%[1]s
`, k, ruleList(rs))
	}
	return []byte(s + `
pub authorized : SafeChange (normalized submitted) (transaction decoded_current) (transaction decoded_candidate)
authorized = compose (normalized submitted) (transaction decoded_current) (transaction decoded_candidate)
  submitted_safe refl refl lower_current lower_candidate
`)
}

func liveCompilerRoot() (string, error) {
	base := os.Getenv("RATTLE_ROOT")
	if !filepath.IsAbs(base) {
		return "", errors.New("absolute RATTLE_ROOT required")
	}
	// Resolve links before any Join can lexically collapse a following "..".
	resolved, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(resolved, "\r\n") {
		return "", errors.New("invalid toolchain path")
	}
	return resolved, nil
}

func components(ctx context.Context, root string) (object, error) {
	base, err := liveCompilerRoot()
	if err != nil {
		return nil, err
	}
	return componentsAt(ctx, root, base)
}

func componentsAt(ctx context.Context, root, base string) (object, error) {
	profile, err := readRegular(ctx, filepath.Join(root, "profiles/nft-input-ipv4-v1.json"), 1<<20)
	if err != nil || digest(profile) != profilePin {
		return nil, errors.New("unsupported backend profile")
	}
	files := []string{"specs/Lib.antt", "proofs/Lib.antt", "proofs/Indexed.antt", "proofs/Invariants.antt",
		".bazelrc", ".bazelversion", "scripts/toolchain.sh", "src/lib.rt", "BUILD.bazel", "MODULE.bazel", "control/go.mod"}
	// Bind all imported Core sources, including offline analyses.
	for _, name := range append([]string{"Coverage", "Shadow", "Measure", "Mixed", "ProfileMeasure"}, backendModules...) {
		files = append(files, modelPath("", name))
	}
	// RecheckLive and reportObject interpret the same evidence as the
	// verifier. Bind their sources for both approvals and rejections.
	for _, name := range []string{
		"backend", "counters", "batch", "render", "checker", "engine", "measure", "terms", "partition",
		"policy", "verify", "diff", "network", "profile", "profile_measure", "models", "shadow", "live_recheck", "recheck",
	} {
		files = append(files, "control/"+name+".go")
	}
	hashes := map[string]string{}
	for _, path := range files {
		data, e := readRegular(ctx, filepath.Join(root, path), 4<<20)
		if e != nil {
			return nil, e
		}
		hashes[path] = digest(data)
	}
	compiler, err := compilerDigest(ctx, filepath.Join(base, "build/rattle"))
	if err != nil {
		return nil, err
	}
	return object{"profile": ProfileID, "profile_sha256": profilePin, "compiler_sha256": compiler, "model_sha256": hashes}, ctx.Err()
}

// A FIFO can block in open before Stat. Stream only the initial extent of
// a regular file and observe cancellation between chunks of a large binary.
func compilerDigest(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	bin, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return "", err
	}
	defer bin.Close()
	info, err := bin.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", errors.New("expected a nonempty regular compiler file")
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	for remaining := info.Size(); remaining > 0; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := io.ReadFull(bin, buf[:min(remaining, int64(len(buf)))])
		if err != nil {
			return "", err
		}
		h.Write(buf[:n])
		remaining -= int64(n)
	}
	if n, err := bin.Read(buf[:1]); n != 0 || err != io.EOF {
		return "", errors.New("compiler changed while hashing")
	}
	return hex.EncodeToString(h.Sum(nil)), ctx.Err()
}

// LiveFiles contains the four snapshots from one revision. The caller owns
// the generation source and serializes readback and application.
type LiveFiles struct {
	Files
	Running    string
	Generation uint64
}

func (l LiveFiles) capture(ctx context.Context) (snapshot, []byte, object, error) {
	if l.Generation == 0 {
		return snapshot{}, nil, nil, errors.New("invalid generation")
	}
	s, e := fingerprint(ctx, l.Files)
	if e != nil {
		return snapshot{}, nil, nil, e
	}
	data, e := readRegular(ctx, l.Running, 4<<20)
	if e != nil {
		return snapshot{}, nil, nil, e
	}
	state := object{"generation": l.Generation, "input_sha256": object{"current": s.hashes.Current, "candidate": s.hashes.Candidate, "operator": s.hashes.Operator, "running": digest(data)}}
	return s, data, state, nil
}

// Resolve before Join or Abs can collapse a symlink followed by "..".
// Proof generation and hashing must use the same physical checkout.
type liveCheckout struct {
	path, root string
	info       os.FileInfo
}

func resolveLiveCheckout(path string) (liveCheckout, error) {
	if path == "" {
		path = "."
	}
	full := path
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return liveCheckout{}, err
		}
		full = cwd + string(os.PathSeparator) + path
	}
	root, err := filepath.EvalSymlinks(full)
	if err != nil {
		return liveCheckout{}, err
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return liveCheckout{}, errors.New("invalid live checkout")
	}
	return liveCheckout{path, root, info}, nil
}

// Detect a retargeted caller path or a replacement at the resolved name.
// The caller still owns the writer lock throughout each operation.
func (c liveCheckout) check() error {
	for _, name := range []string{c.path, c.root} {
		if now, err := os.Stat(name); err != nil || !os.SameFile(c.info, now) {
			return errors.New("live checkout changed")
		}
	}
	return nil
}

type grant struct {
	liveCheckout
	used          atomic.Bool
	batch, report []byte
	ids           proofIDs
	counters      *counterSnapshot
}

// LiveApproval copies share one atomic consumption flag. Only the verifier
// can create the internal grant. Serialized evidence has no such flag.
type LiveApproval struct{ g *grant }

func (a LiveApproval) Report() []byte {
	if a.g == nil {
		return nil
	}
	return bytes.Clone(a.g.report)
}
func backendReport(ids proofIDs, state, parts object, batch []byte, namespace uint64) ([]byte, error) {
	r := object{"schema": "rattle-nft-approval/v1", "status": "PASS", "snapshot": state, "components": parts, "proof_sha256": object{"binding": ids.binding, "certificate": ids.certificate}, "transaction_sha256": digest(batch)}
	if namespace != 0 {
		r["schema"] = "rattle-nft-approval/v2"
		r["comparison"] = "monotone-counters/v1"
		state["namespace"] = namespace
	}
	return canonical(r)
}
func evidenceOK(ctx context.Context, root string, ids proofIDs) error {
	work := filepath.Join(root, ".work")
	if err := checkWorkspace(work); err != nil {
		return err
	}
	for _, id := range []string{ids.binding, ids.certificate} {
		path := filepath.Join(work, id+".antt")
		st, e := os.Lstat(path)
		if e != nil || !workspaceFile(st) {
			return errors.New("missing or invalid proof file")
		}
		b, e := readRegular(ctx, path, 4<<20)
		if e != nil || digest(b) != id {
			return errors.New("proof evidence changed")
		}
	}
	return nil
}

// Consume spends a grant on the first attempt, even on a stale input.
func (a LiveApproval) Consume(ctx context.Context, live LiveFiles, report []byte) ([]byte, error) {
	return a.g.consume(ctx, live, 0, report, nil)
}

func (g *grant) consume(ctx context.Context, live LiveFiles, namespace uint64, report []byte, audit *CounterAudit) ([]byte, error) {
	if g == nil || !g.used.CompareAndSwap(false, true) {
		return nil, errors.New("no unspent approval")
	}
	if (g.counters != nil) != (namespace != 0) || (g.counters != nil) != (audit != nil) {
		return nil, errors.New("invalid approval mode or namespace")
	}
	if !bytes.Equal(g.report, report) {
		return nil, errors.New("changed report")
	}
	_, listing, state, e := live.capture(ctx)
	if e != nil {
		return nil, e
	}
	// Keep the exact input digests, including the refreshed listing, before
	// substituting the verified digest for report comparison.
	captured := maps.Clone(state["input_sha256"].(object))
	if g.counters != nil {
		hashes := state["input_sha256"].(object)
		*audit = CounterAudit{g.counters.raw, hashes["running"].(string)}
		current, e := decodeTable(listing, true)
		if e != nil {
			return nil, e
		}
		refreshed, e := maskCounters(listing, len(current))
		if e != nil || !g.counters.accepts(refreshed) {
			return nil, errors.New("running snapshot changed")
		}
		// The verified report contains the original raw digest. Keep the
		// refreshed digest in the audit and recheck every other input below.
		hashes["running"] = g.counters.raw
	}
	parts, e := components(ctx, g.root)
	if e != nil {
		return nil, e
	}
	expected, e := backendReport(g.ids, state, parts, g.batch, namespace)
	if e != nil || !bytes.Equal(expected, report) {
		return nil, errors.New("stale approval")
	}
	if e = evidenceOK(ctx, g.root, g.ids); e != nil {
		return nil, e
	}
	_, _, after, e := live.capture(ctx)
	if e != nil {
		return nil, e
	}
	if !maps.Equal(captured, after["input_sha256"].(object)) {
		return nil, errors.New("stale approval")
	}
	if e = g.check(); e != nil {
		return nil, e
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return bytes.Clone(g.batch), nil
}
func VerifyLive(ctx context.Context, root string, live LiveFiles, budget int) (LiveApproval, error) {
	g, err := verifyLive(ctx, root, live, budget, 0)
	return LiveApproval{g}, err
}
func verifyLive(ctx context.Context, root string, live LiveFiles, budget int, namespace uint64) (*grant, error) {
	g, err := checkLive(ctx, root, live, budget, namespace)
	if err != nil {
		var r *Rejection
		if errors.As(err, &r) {
			return nil, err
		}
		return nil, inconclusive(ctx, err)
	}
	return g, nil
}

var errLiveInputsChanged = errors.New("live inputs changed during verification")

func checkLive(ctx context.Context, path string, live LiveFiles, budget int, namespace uint64) (*grant, error) {
	if e := validBudget(budget); e != nil {
		return nil, e
	}
	s, listing, state, e := live.capture(ctx)
	if e != nil {
		return nil, e
	}
	base, e := liveCompilerRoot()
	if e != nil {
		return nil, e
	}
	checkout, e := resolveLiveCheckout(path)
	if e != nil {
		return nil, e
	}
	root := checkout.root
	parts, e := componentsAt(ctx, root, base)
	if e != nil {
		return nil, e
	}
	running, e := decodeTable(listing, true)
	if e != nil {
		return nil, e
	}
	all, e := parsePolicies(s, false)
	if e != nil {
		return nil, e
	}
	if !slices.Equal(running, all[0]) {
		return nil, errors.New("running policy mismatch")
	}
	var counters *counterSnapshot
	if namespace != 0 {
		counters, e = maskCounters(listing, len(running))
		if e != nil {
			return nil, e
		}
	}
	hits, trees, e := propose(ctx, all, budget, false)
	if e != nil {
		return nil, e
	}
	term := certificateTerm(all, hits, trees)
	binding, e := bindingTerm(s, hits, false)
	if e != nil {
		return nil, e
	}
	deps := []string{"Input", "PacketSets"}
	var batch []byte
	if len(hits) == 0 {
		batch, e = render(all[1])
		if e != nil {
			return nil, e
		}
		expected, e := expectedBatch(s.candidate)
		if e != nil || !bytes.Equal(expected, batch) {
			return nil, errors.New("candidate projection mismatch")
		}
		candidate, e := decodeTable(batch, false)
		if e != nil {
			return nil, e
		}
		binding = attachBackend(binding, running, candidate)
		deps = backendModules
	}
	ids, e := checkModelAt(ctx, root, base, term, binding, deps...)
	if e != nil {
		return nil, e
	}
	if e = liveEvidenceOK(ctx, root, parts, ids, deps); e != nil {
		return nil, e
	}
	// Both decisions describe one exact snapshot. Only counter consumption
	// may substitute a refreshed listing, never verification or recheck.
	_, _, after, e := live.capture(ctx)
	if e != nil {
		return nil, e
	}
	if !sameJSON(state, after) {
		return nil, errLiveInputsChanged
	}
	if e = checkout.check(); e != nil {
		return nil, e
	}
	if len(hits) > 0 {
		result := object{
			"schema": "rattle-nft-rejection/v1", "status": "FAIL", "violations": hits,
			"snapshot": state, "components": parts, "comparison": "exact/v1",
			"proof_sha256": object{"binding": ids.binding, "certificate": ids.certificate},
		}
		if namespace != 0 {
			result["comparison"] = "monotone-counters/v1"
			state["namespace"] = namespace
		}
		// Preserve the original diagnostic fields alongside the live snapshot.
		p := proposal{report: result}
		d := documents{"current": s.current, "candidate": s.candidate, "operator": s.operator, "running": listing}
		result, e = p.finish(ctx, d, ids)
		if e != nil {
			return nil, e
		}
		report, e := canonical(result)
		if e != nil {
			return nil, e
		}
		return nil, &Rejection{1, report}
	}
	report, e := backendReport(ids, state, parts, batch, namespace)
	if e != nil {
		return nil, e
	}
	return &grant{liveCheckout: checkout, batch: batch, report: report, ids: ids, counters: counters}, nil
}

// Both outcomes must describe the captured components and the actual proof
// inputs. A policy rejection has no transaction or backend lowering proof.
func liveEvidenceOK(ctx context.Context, root string, parts object, ids proofIDs, deps []string) error {
	after, err := components(ctx, root)
	if err != nil || !sameJSON(parts, after) {
		return errors.New("verification components changed")
	}
	hashes := after["model_sha256"].(map[string]string)
	for _, name := range append([]string{"Spec", "Coverage"}, deps...) {
		path := filepath.ToSlash(modelPath("", name))
		if hashes[path] == "" || hashes[path] != ids.components[modelKey(name)] {
			return errors.New("live proof model mismatch: " + name)
		}
	}
	return evidenceOK(ctx, root, ids)
}

// ReadbackFence identifies both sides of one attempted replacement. Store
// it with the checkpoint under the external writer's authentication. Its
// hashes detect changed bytes but do not authenticate the journal itself.
type ReadbackFence struct {
	Namespace         uint64 `json:"namespace"`
	Generation        uint64 `json:"generation"`
	PreviousSHA256    string `json:"previous_sha256"`
	TransactionSHA256 string `json:"transaction_sha256"`
}

// UnmarshalJSON requires one complete checkpoint. Decoding into a reused
// struct must never fill missing fields from a previous transaction.
func (f *ReadbackFence) UnmarshalJSON(data []byte) (err error) {
	*f = ReadbackFence{}
	defer parseError(&err)
	require(len(data) <= 4096, "readback fence too large")
	m := fields(document(data), "namespace generation previous_sha256 transaction_sha256")
	next := ReadbackFence{
		Namespace:         unsigned(m["namespace"]),
		Generation:        unsigned(m["generation"]),
		PreviousSHA256:    str(m["previous_sha256"]),
		TransactionSHA256: str(m["transaction_sha256"]),
	}
	require(next.Namespace != 0 && next.Generation != 0, "missing writer identity")
	for _, pin := range []string{next.PreviousSHA256, next.TransactionSHA256} {
		b, e := hex.DecodeString(pin)
		require(e == nil && len(b) == sha256.Size && hex.EncodeToString(b) == pin, "invalid readback digest")
	}
	require(next.PreviousSHA256 != next.TransactionSHA256, "identical checkpoint digests")
	*f = next
	return nil
}

// NewReadbackFence takes the refreshed numeric listing and the exact batch
// returned by Consume, under the same writer lock. No approval is created.
func NewReadbackFence(namespace, generation uint64, previous, tx []byte) (ReadbackFence, error) {
	if namespace == 0 || generation == 0 {
		return ReadbackFence{}, errors.New("missing writer identity")
	}
	old, err := decodeTable(previous, true)
	if err != nil {
		return ReadbackFence{}, err
	}
	next, err := decodeTable(tx, false)
	if err != nil {
		return ReadbackFence{}, err
	}
	if slices.Equal(old, next) {
		return ReadbackFence{}, errors.New("indistinguishable revisions")
	}
	return ReadbackFence{namespace, generation, digest(previous), digest(tx)}, nil
}

// Observe identifies the installed rules after an uncertain response, before
// advancing the protected generation. It cannot tell whether an attempt ran
// and never grants permission to retry. An error leaves the outcome unknown.
func (f ReadbackFence) Observe(namespace, generation uint64, previous, tx, listing []byte) (string, error) {
	if namespace == 0 || generation == 0 || namespace != f.Namespace || generation != f.Generation ||
		len(previous) > 4<<20 || len(tx) > 4<<20 || digest(previous) != f.PreviousSHA256 || digest(tx) != f.TransactionSHA256 {
		return "", errors.New("stale readback fence")
	}
	old, err := decodeTable(previous, true)
	if err != nil {
		return "", err
	}
	next, err := decodeTable(tx, false)
	if err != nil {
		return "", err
	}
	current, err := decodeTable(listing, true)
	if err != nil {
		return "", err
	}
	was, now := slices.Equal(current, old), slices.Equal(current, next)
	if was == now {
		return "", errors.New("ambiguous or unexpected installed policy")
	}
	if now {
		return "candidate", nil
	}
	return "previous", nil
}

// CheckRecovery identifies the installed policy only if the supplied rollback
// is the canonical batch for the fenced previous listing. Call it under the
// writer lock before submission and on recovery with a fresh complete listing.
// It never issues a grant or authorizes rollback.
func (f ReadbackFence) CheckRecovery(namespace, generation uint64, previous, tx, rollback, listing []byte) (string, error) {
	side, err := f.Observe(namespace, generation, previous, tx, listing)
	if err != nil {
		return "", err
	}
	if err := CheckReadback(rollback, previous); err != nil {
		return "", err
	}
	return side, nil
}
