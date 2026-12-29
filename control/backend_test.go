// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestShadowCertificates(t *testing.T) {
	ctx := context.Background()
	data, e := os.ReadFile("../examples/shadow.json")
	if e != nil {
		t.Fatal(e)
	}
	for index, status := range []string{"NONE", "PARTIAL", "FULL", "NONE"} {
		p, e := shadowProof(ctx, data, index, 10000)
		if e != nil || p.report["status"] != status {
			t.Fatal(status, p.report, e)
		}
		if !testing.Short() {
			if _, err := p.check(ctx, "..", documents{"acl": data}); err != nil {
				t.Fatal(err)
			}
		}
		switch status {
		case "PARTIAL":
			w := p.report["witnesses"].(object)
			if w["blocked"].(object)["src"] != "198.51.100.0" || w["live"].(object)["src"] != "198.51.100.128" {
				t.Fatal(w)
			}
			rejectProof(t, p, p.claim, regexp.MustCompile("blocked = record .*").ReplaceAllString(p.binding, "blocked = unauthorized_packet"))
		case "FULL":
			rejectProof(t, p, p.claim, strings.Replace(p.binding, "count selected.prefix ≡ 2", "count selected.prefix ≡ 1", 1))
		}
	}
	for _, i := range []int{-1, 4} {
		if _, e := shadowProof(ctx, data, i, 10000); e == nil {
			t.Fatal(i)
		}
	}
	if _, e := shadowProof(ctx, data, 2, 1); e == nil {
		t.Fatal("budget")
	}
	a := strings.Replace(strings.Replace(ping, "0.0.0.0/0", "0.0.0.0/1", 1), "permit", "deny", 1)
	b := strings.Replace(ping, "0.0.0.0/0", "128.0.0.0/1", 1)
	acl := []byte("[" + a + "," + b + "," + ping + "]")
	p, e := shadowProof(ctx, acl, 2, 10000)
	if e != nil || p.report["status"] != "FULL" {
		t.Fatal(e, p.report)
	}
	if !testing.Short() {
		if _, e := p.check(ctx, "..", documents{"acl": acl}); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := shadowProof(ctx, []byte("["+a+","+b+","+ping+",{}]"), 2, 10000); e == nil {
		t.Fatal("suffix")
	}
}

func TestLiveComponents(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	for _, name := range []string{"Lib", "Indexed", "Invariants", "compiler"} {
		t.Run(name, func(t *testing.T) {
			v1, err := VerifyLive(ctx, "..", live, DefaultBudget)
			if err != nil {
				t.Fatal(err)
			}
			v2, err := VerifyLiveCounters(ctx, "..", live, 42, DefaultBudget)
			if err != nil {
				t.Fatal(err)
			}
			base := os.Getenv("RATTLE_ROOT")
			reason := "stale approval"
			if name == "compiler" {
				tmp := t.TempDir()
				t.Setenv("RATTLE_ROOT", tmp)
				requireUnknownLive(t, live)
				if err := os.Mkdir(filepath.Join(tmp, "build"), 0700); err != nil {
					t.Fatal(err)
				}
				fifo := filepath.Join(tmp, "build", "rattle")
				if err := syscall.Mkfifo(fifo, 0600); err != nil {
					t.Fatal(err)
				}
				// No writer opens the pipe. Reject it without waiting for a peer.
				done := make(chan error, 1)
				go func() { _, e := compilerDigest(ctx, fifo); done <- e }()
				reason = "expected a nonempty regular compiler file"
				select {
				case e := <-done:
					if e == nil || e.Error() != reason {
						t.Fatal("FIFO", e)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("blocked opening compiler FIFO")
				}
				requireUnknownLive(t, live)
			} else {
				path := "proofs/" + name + ".antt"
				v1.g.root = damagedEvidence(t, v1.g, path)
				v2.approval.root = damagedEvidence(t, v2.approval, path)
			}
			spend := func(want string) {
				t.Helper()
				if tx, e := v1.Consume(ctx, live, v1.Report()); tx != nil || e == nil || e.Error() != want {
					t.Fatalf("v1 expected %q, got %v", want, e)
				}
				if tx, _, e := v2.Consume(ctx, live, 42, v2.Report()); tx != nil || e == nil || e.Error() != want {
					t.Fatalf("v2 expected %q, got %v", want, e)
				}
			}
			spend(reason)
			t.Setenv("RATTLE_ROOT", base)
			v1.g.root, v2.approval.root = "..", ".."
			spend("no unspent approval")
		})
	}
}

func TestBackendEvents(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	// A repeated explicit deny increments only the first rule's counter.
	// Fallthrough yields the same verdict and a different event.
	p := proposal{deps: backendModules, claim: `from Rattle.check_acl.crate.proofs.Backend use transaction
from Rattle.check_acl.crate.proofs.Execution use Frame, execute
from Rattle.check_acl.crate.proofs.Interfaces use pair
from Rattle.rattle_net_acl.specs use Rule
from std.Bool use false
from std.List use [], ◌∷◌
from std.Path use refl, ◌≡◌
abbrev query : Frame
query = record { zones = []; path = pair 1 0;
  header = record { family = 4; fragment = false; packet = record {
    src = 1; dst = 2; protocol = 17; sport = 44000; dport = 42001 } } }
abbrev deny : Rule
deny = record { src = 0; src_prefix = 0; dst = 0; dst_prefix = 0;
  protocol = 17; sport_lo = 44000; sport_hi = 44000; dport_lo = 42001; dport_hi = 42002; permit = false }
pub explicit_event : (execute query (transaction (deny ∷ deny ∷ []))).trace ≡ 1 ∷ []
explicit_event = refl
pub default_event : (execute query (transaction [])).trace ≡ 0 ∷ []
default_event = refl
`, binding: "from Rattle.check_acl.crate.proofs.Certificate use explicit_event, default_event\n"}
	if _, err := checkModel(context.Background(), "..", []byte(p.claim), []byte(p.binding), p.deps...); err != nil {
		t.Fatal(err)
	}
	mutate(t, p, "trace ≡ 1 ∷ []", "trace ≡ 2 ∷ []")
	mutate(t, p, "trace ≡ 0 ∷ []", "trace ≡ 1 ∷ []")
}

func TestLiveApproval(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the checker")
	}
	ctx := context.Background()
	f := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 7}
	approve := func() LiveApproval {
		a, e := VerifyLive(ctx, "..", f, DefaultBudget)
		if e != nil {
			var r *Rejection
			if errors.As(e, &r) {
				t.Fatal(string(r.Report))
			}
			t.Fatal(e)
		}
		return a
	}
	a := approve()
	report := a.Report()
	answers := make(chan []byte, 2)
	for i := 0; i < 2; i++ {
		go func(copy LiveApproval) { b, _ := copy.Consume(ctx, f, report); answers <- b }(a)
	}
	x, y := <-answers, <-answers
	if (x == nil) == (y == nil) {
		t.Fatal("expected a single successful consumer")
	}
	if x == nil {
		x = y
	}
	checkKernel(t, ctx, x, f.Files)
	for _, kind := range []string{"generation", "report", "counter", "proof", "candidate", "operator"} {
		g := approve()
		current := f
		receipt := g.Report()
		switch kind {
		case "generation":
			current.Generation++
		case "report":
			receipt[0] = ' '
		case "counter":
			raw, err := os.ReadFile(f.Running)
			if err != nil {
				t.Fatal(err)
			}
			current.Running = t.TempDir() + "/changed"
			changed := bytes.Replace(raw, []byte(`"packets": 0`), []byte(`"packets": 1`), 1)
			if bytes.Equal(changed, raw) || os.WriteFile(current.Running, changed, 0600) != nil {
				t.Fatal("fixture")
			}
		case "proof":
			// Flip the identifier in a private copy, never mutate shared proof files.
			ids := g.g.ids
			ids.binding = strings.Repeat("0", 64)
			if evidenceOK(ctx, "..", ids) == nil {
				t.Fatal("missing proof accepted")
			}
			g.g.ids = ids
		case "candidate":
			current.Candidate = current.Current
		case "operator":
			data, err := os.ReadFile(f.Operator)
			current.Operator = t.TempDir() + "/operator"
			if err != nil || os.WriteFile(current.Operator, append(data, 32), 0600) != nil {
				t.Fatal("operator fixture")
			}
		}
		if _, e := g.Consume(ctx, current, receipt); e == nil {
			t.Fatal(kind)
		}
		if _, e := g.Consume(ctx, f, g.Report()); e == nil {
			t.Fatal("second use", kind)
		}
	}
	for _, mode := range []string{"budget", "mismatch", "unsafe"} {
		copy := f
		limit := DefaultBudget
		code := 2
		switch mode {
		case "budget":
			limit = 1
		case "mismatch":
			copy.Current = f.Candidate
		case "unsafe":
			copy.Candidate = "../examples/candidate.json"
			code = 1
		}
		g, e := VerifyLive(ctx, "..", copy, limit)
		var r *Rejection
		if !errors.As(e, &r) || r.Code != code || g.g != nil {
			t.Fatal(mode, e)
		}
	}
}

func TestLiveRejection(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	live := LiveFiles{exampleFiles(t), "../examples/backend-running.json", 1}
	live.Candidate = "../examples/candidate.json"
	parts, err := components(ctx, "..")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for key, path := range map[string]string{"current": live.Current, "candidate": live.Candidate, "operator": live.Operator, "running": live.Running} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want[key] = digest(b)
	}
	seen := map[string]bool{}
	for _, tc := range []struct{ generation, namespace uint64 }{{1, 0}, {2, 0}, {1, 10}, {1, 20}} {
		live.Generation = tc.generation
		var exact LiveApproval
		var counters CounterApproval
		var r *Rejection
		if tc.namespace == 0 {
			exact, err = VerifyLive(ctx, "..", live, DefaultBudget)
		} else {
			counters, err = VerifyLiveCounters(ctx, "..", live, tc.namespace, DefaultBudget)
		}
		if !errors.As(err, &r) || r.Code != 1 || exact.g != nil || counters.approval != nil {
			t.Fatal(tc, "expected rejection without approval", err)
		}
		if tx, e := exact.Consume(ctx, live, r.Report); e == nil || tx != nil {
			t.Fatal("rejection authorized an exact transaction")
		}
		if tx, _, e := counters.Consume(ctx, live, max(1, tc.namespace), r.Report); e == nil || tx != nil {
			t.Fatal("rejection authorized a counter transaction")
		}
		doc := document(r.Report).(object)
		if seen[digest(r.Report)] || doc["schema"] != "rattle-nft-rejection/v1" || doc["status"] != "FAIL" ||
			doc["violations"].(object)["unauthorized"] == nil || !sameJSON(doc["components"], parts) || !sameJSON(doc["input_sha256"], want) {
			t.Fatal(tc, "ambiguous or incomplete rejection")
		}
		seen[digest(r.Report)] = true
		for _, key := range []string{"transaction_sha256", "transaction", "ruleset", "batch", "approval"} {
			if _, ok := doc[key]; ok {
				t.Fatal(tc, key)
			}
		}
		s := doc["snapshot"].(object)
		if !sameJSON(s["input_sha256"], want) || unsigned(s["generation"]) != tc.generation {
			t.Fatal(tc, s)
		}
		if tc.namespace == 0 {
			if _, ok := s["namespace"]; ok || doc["comparison"] != "exact/v1" {
				t.Fatal("unexpected exact-mode identity")
			}
		} else if unsigned(s["namespace"]) != tc.namespace || doc["comparison"] != "monotone-counters/v1" {
			t.Fatal("missing counter-mode identity")
		}
		proof := doc["proof_sha256"].(object)
		ids := proofIDs{binding: str(proof["binding"]), certificate: str(proof["certificate"]), components: map[string]string{}}
		if !validProofIDs(ids.binding, ids.certificate) || doc["binding"] != ".work/"+ids.binding+".antt" ||
			doc["certificate"] != ".work/"+ids.certificate+".antt" {
			t.Fatal("proof path mismatch")
		}
		deps := []string{"Input", "PacketSets"}
		for _, name := range []string{"Spec", "Coverage", "Input", "PacketSets"} {
			key := modelKey(name)
			ids.components[key] = str(doc[key])
		}
		if e := liveEvidenceOK(ctx, "..", parts, ids, deps); e != nil {
			t.Fatal(e)
		}
		if len(seen) == 1 {
			// Drift only in private copies. No shared evidence files are changed.
			for path, reason := range map[string]string{
				"control/backend.go":    "verification components changed",
				str(doc["binding"]):     "proof evidence changed",
				str(doc["certificate"]): "proof evidence changed",
			} {
				root := damagedReportEvidence(t, "..", r.Report, ids, path)
				if e := liveEvidenceOK(ctx, root, parts, ids, deps); e == nil || e.Error() != reason {
					t.Fatal("unexpected evidence result", path, e)
				}
			}
			delete(ids.components, "spec_sha256")
			if e := liveEvidenceOK(ctx, "..", parts, ids, deps); e == nil {
				t.Fatal("accepted unbound proof")
			}
		}
	}
}

func TestStrictReadback(t *testing.T) {
	data, e := os.ReadFile("../examples/backend-running.json")
	if e != nil {
		t.Fatal(e)
	}
	tx, _ := render(nil)
	if e = CheckReadback(tx, data); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"counter", "policy", "expression", "handle", "extra", "verdict", "mask", "type", "missing", "duplicate"} {
		doc := document(data).(object)
		ops := array(doc["nftables"])
		body := ops[3].(object)["rule"].(object)
		expr := array(body["expr"])
		switch k {
		case "policy":
			ops[2].(object)["chain"].(object)["policy"] = "accept"
		case "counter":
			expr[1].(object)["counter"].(object)["packets"] = false
		case "expression":
			body["expr"] = append(expr, object{"ct": "state"})
		case "handle":
			body["handle"] = 1
		case "extra":
			doc["nftables"] = append(ops, ops[1])
		case "missing":
			doc["nftables"] = ops[:len(ops)-1]
		case "verdict":
			expr[2] = object{"accept": nil}
		case "mask":
			array(expr[0].(object)["match"].(object)["left"].(object)["&"])[1] = 8191
		case "type":
			ops[2].(object)["chain"].(object)["prio"] = false
		case "duplicate":
			ops[2].(object)["chain"].(object)["handle"] = body["handle"]
		}
		if CheckReadback(tx, encodeTest(t, doc)) == nil {
			t.Fatal("accepted invalid listing", k)
		}
	}
}

func TestBackendRoundtrip(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Linux network namespaces and Rattle")
	}
	ctx := context.Background()
	f := exampleFiles(t)
	old := []object{{"action": "deny", "src": "10.0.0.0/8", "dst": "192.0.2.0/24", "protocol": "udp", "sport": []int{0, 65535}, "dport": []int{1000, 2000}}, {"action": "deny", "src": "192.0.2.1/32", "dst": "192.0.2.0/24", "protocol": "icmp"}}
	raw, e := os.ReadFile(f.Candidate)
	if e != nil {
		t.Fatal(e)
	}
	next := append(old, array(document(raw))[0].(object))
	if os.WriteFile(f.Current, encodeTest(t, old), 0600) != nil || os.WriteFile(f.Candidate, encodeTest(t, next), 0600) != nil {
		t.Fatal("fixture")
	}
	live := LiveFiles{f, t.TempDir() + "/listing", 8}
	rollback, e := expectedBatch(encodeTest(t, old))
	if e != nil {
		t.Fatal(e)
	}
	exerciseKernel(t, ctx, rollback, Files{f.Current, f.Current, f.Operator}, false, live.Running)
	a, e := VerifyLive(ctx, "..", live, DefaultBudget)
	if e != nil {
		var r *Rejection
		if errors.As(e, &r) {
			t.Fatal(string(r.Report))
		}
		t.Fatal(e)
	}
	tx, e := a.Consume(ctx, live, a.Report())
	if e != nil {
		t.Fatal(e)
	}
	checkKernel(t, ctx, tx, f)
	snap, e := fingerprint(ctx, f)
	if e != nil {
		t.Fatal(e)
	}
	p, hits := certificateCase(t, snap)
	binding, e := bindingTerm(snap, hits, false)
	if e != nil {
		t.Fatal(e)
	}
	before, e := decodeTable(rollback, false)
	if e != nil {
		t.Fatal(e)
	}
	after, e := decodeTable(tx, false)
	if e != nil {
		t.Fatal(e)
	}
	p.binding = string(attachBackend(binding, before, after))
	p.deps = backendModules
	after[0], after[1] = after[1], after[0]
	rejectProof(t, p, p.claim, string(attachBackend(binding, before, after)))
}

func TestReorderedBatchAndEndpoints(t *testing.T) {
	raw := encodeTest(t, edgeSet(128, false)["approved"].([]object)[:2])
	tx, e := expectedBatch(raw)
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"order", "address", "prefix", "high", "low", "protocol", "action", "guard", "chain"} {
		doc := document(tx).(object)
		rows := array(doc["nftables"])
		body := func(i int) object { return rows[i].(object)["add"].(object) }
		expr := func(i int) []any { return array(body(i)["rule"].(object)["expr"]) }
		match := func(i, j int) object { return expr(i)[j].(object)["match"].(object) }
		switch name {
		case "order":
			rows[4], rows[5] = rows[5], rows[4]
		case "address":
			match(4, 0)["right"] = "198.51.100.41"
		case "prefix":
			match(5, 0)["right"].(object)["prefix"].(object)["len"] = 1
		case "high":
			match(4, 2)["right"] = object{"range": []int{0, 65534}}
		case "low":
			match(4, 2)["right"] = object{"range": []int{1, 65535}}
		case "protocol":
			match(4, 3)["left"].(object)["payload"].(object)["protocol"] = "udp"
		case "action":
			expr(4)[5] = object{"drop": nil}
		case "guard":
			match(3, 0)["right"] = 1
		case "chain":
			body(2)["chain"].(object)["policy"] = "accept"
		}
		bad, err := canonical(doc)
		if err != nil || bytes.Equal(bad, tx) {
			t.Fatal("invalid mutation", name, err)
		}
		r := receipt{Status: "PASS", Schema: "rattle-acl-engine/v1", Certificate: strings.Repeat("a", 64), Binding: strings.Repeat("b", 64), Ruleset: bad, Digest: digest(bad)}
		snap := snapshot{candidate: raw}
		if _, err = decode(append(encodeTest(t, r), '\n'), snap); err == nil || err.Error() != "transaction differs from submitted ACL" {
			t.Fatal("expected projection rejection", name, err)
		}
	}
}

func TestReadbackFence(t *testing.T) {
	before, err := os.ReadFile("../examples/backend-running.json")
	if err != nil {
		t.Fatal(err)
	}
	batch := func(name string) []byte {
		b, err := os.ReadFile("../examples/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		tx, err := expectedBatch(b)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	tx := batch("approved")
	old := batch("current")
	if _, err := NewReadbackFence(42, 7, before, old); err == nil {
		t.Fatal("identical sides")
	}
	f, err := NewReadbackFence(42, 7, before, tx)
	if err != nil {
		t.Fatal(err)
	}
	if side, err := f.Observe(42, 7, before, tx, before); err != nil || side != "previous" {
		t.Fatal(side, err)
	}
	if side, err := f.CheckRecovery(42, 7, before, tx, old, before); err != nil || side != "previous" {
		t.Fatal("recovery preflight", side, err)
	}
	for _, rollback := range [][]byte{nil, tx, batch("candidate"), before, old[:len(old)-1], append(bytes.Clone(old), ' ')} {
		if side, err := f.CheckRecovery(42, 7, before, tx, rollback, before); err == nil || side != "" {
			t.Fatal("accepted invalid rollback", side, err)
		}
	}
	for _, change := range []string{"namespace", "generation", "checkpoint", "transaction", "unknown", "same", "alteredGuard", "zero"} {
		t.Run(change, func(t *testing.T) {
			n, g, prior, next, live, pin := uint64(42), uint64(7), before, tx, before, f
			switch change {
			case "namespace":
				n++
			case "generation":
				g++
			case "checkpoint":
				prior = append(bytes.Clone(before), ' ')
			case "transaction":
				next = batch("candidate")
			case "unknown":
				live = []byte("{}")
			case "same":
				next = old
				pin.TransactionSHA256 = digest(old)
			case "alteredGuard":
				live = bytes.Replace(before, []byte(`"drop": null`), []byte(`"accept": null`), 1)
			case "zero":
				pin = ReadbackFence{}
			}
			if side, err := pin.Observe(n, g, prior, next, live); err == nil || side != "" {
				t.Fatal(side, err)
			}
			if side, err := pin.CheckRecovery(n, g, prior, next, old, live); err == nil || side != "" {
				t.Fatal("recovered from invalid state", side, err)
			}
		})
	}
}

func TestReadbackJournal(t *testing.T) {
	f := ReadbackFence{42, ^uint64(0), digest([]byte("old")), digest([]byte("new"))}
	raw := encodeTest(t, f)
	var restored ReadbackFence
	if err := json.Unmarshal(raw, &restored); err != nil || restored != f {
		t.Fatal("journal round trip", err)
	}
	for _, change := range []struct{ from, to string }{
		{`"namespace":42`, `"namespace":12,"namespace":42`},
		{`"namespace":42`, `"namespac\u0065":12,"namespace":42`},
		{`"namespace":42`, `"Namespace":42`},
		{`"namespace":42`, `"namespace":42,"extra":true`},
		{`"namespace":42,`, ""},
		{`"namespace":42`, `"namespace":0`},
		{`"namespace":42`, `"namespace":null`},
		{"18446744073709551615", "18446744073709551616"},
		{f.PreviousSHA256, strings.ToUpper(f.PreviousSHA256)},
		{f.TransactionSHA256, f.PreviousSHA256},
		{f.TransactionSHA256, "short"},
	} {
		bad := bytes.Replace(raw, []byte(change.from), []byte(change.to), 1)
		if bytes.Equal(bad, raw) {
			t.Fatal("fixture unchanged", change)
		}
		restored = f
		if err := json.Unmarshal(bad, &restored); err == nil || restored != (ReadbackFence{}) {
			t.Errorf("ambiguous or incomplete checkpoint accepted or retained: %s", change.to)
		}
	}
}
