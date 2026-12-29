// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"
)

const probeSource = "127.0.0.2"

func livePolicy(t *testing.T) []byte {
	permit := fixtureRule("udp", probeSource+"/32", loopback+"/32", 42001)
	permit["sport"] = []int{44000, 44000}
	permit["dport"] = []int{42001, 42002}
	return encodeTest(t, []object{permit})
}

func oldPolicy(t *testing.T, twins bool) []byte {
	if !twins {
		return []byte("[]")
	}
	deny := array(document(livePolicy(t)))[0].(object)
	deny["action"] = "deny"
	return encodeTest(t, []object{deny, deny})
}

type liveReading struct {
	Namespace uint64
	Listing   []byte
}

type writerSetup struct {
	Twins  bool
	Events string
}

// TestKernelChild alone owns this fresh namespace. The parent supplies
// the checked transaction and, after a fresh listing, the saved rollback.
func serveLiveACL(t *testing.T, run command, ns string) {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	read := func() []byte {
		current, err := os.Readlink("/proc/self/ns/net")
		if err != nil || current != ns {
			t.Fatal("namespace changed")
		}
		return run(nil, "nft", "-nj", "list", "ruleset")
	}
	send := func(data []byte) {
		var st syscall.Stat_t
		if syscall.Stat("/proc/self/ns/net", &st) != nil || st.Ino == 0 || enc.Encode(liveReading{st.Ino, data}) != nil {
			t.Fatal("namespace snapshot")
		}
	}
	var mode writerSetup
	if dec.Decode(&mode) != nil {
		t.Fatal("initial policy")
	}
	if mode.Events != "" {
		serveLiveEvents(t, mode.Events, run, read, send, dec)
		return
	}
	candidate := livePolicy(t)
	previous := oldPolicy(t, mode.Twins)
	policies, err := parsePolicies(snapshot{current: previous, candidate: candidate}, true)
	if err != nil {
		t.Fatal(err)
	}
	batch := func(data []byte) []byte {
		b, e := expectedBatch(data)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	install := func(tx []byte, side int) {
		run(tx, "nft", "-j", "-f", "-")
		if e := CheckReadback(tx, read()); e != nil {
			t.Fatal(e)
		}
		for port := 42000; port <= 42003; port++ {
			r := policies.classify("udp", point{0x7f000002, 0x7f000001, 44000, uint64(port)})[side]
			// Backend.SameEvent assigns zero to the policy fallback, and
			// one plus the original index to a match (including explicit deny).
			n := len(policies[side])
			event := 0
			if r != nil {
				event = r.index + 1
			}
			before := read()
			got := localUDP(t, probeSource, 44000, loopback, port)
			after := read()
			if got != packetSource(probeSource, 44000, allows(r)) {
				t.Fatalf("policy %d port %d event %d peer %q", side, port, event, got)
			}
			for label := 0; label <= n; label++ {
				idx := label - 1
				if label == 0 {
					idx = n
				}
				want := packetCount(t, func() []byte { return before }, idx)
				if label == event {
					want++
				}
				if count := packetCount(t, func() []byte { return after }, idx); count != want {
					t.Fatalf("policy %d port %d expected event %d, counter %d got %d want %d", side, port, event, idx, count, want)
				}
			}
		}
	}
	run(nil, "ip", "link", "set", "lo", "up")
	old := batch(previous)
	install(old, 0)
	before := read()
	send(before)
	var request string
	if dec.Decode(&request) != nil || request != "refresh" || !bytes.Equal(before, read()) {
		t.Fatal("refresh")
	}
	if localUDP(t, probeSource, 44000, loopback, 42001) != "" {
		t.Fatal("unexpected delivery under the old policy")
	}
	after := read()
	if packetCount(t, func() []byte { return after }, 0) != packetCount(t, func() []byte { return before }, 0)+1 {
		t.Fatal("missing UDP counter increment")
	}
	send(after)
	var tx []byte
	if dec.Decode(&tx) != nil || !bytes.Equal(tx, batch(candidate)) || !bytes.Equal(after, read()) {
		t.Fatal("unexpected transaction or drift")
	}
	install(tx, 1)
	// Simulate a lost apply response. Keep the candidate installed until
	// the parent requests a fresh observation and supplies the rollback.
	if dec.Decode(&request) != nil || request != "recover" {
		t.Fatal("expected recovery read")
	}
	send(read())
	var rollback []byte
	if dec.Decode(&rollback) != nil || !bytes.Equal(rollback, old) || CheckReadback(tx, read()) != nil {
		t.Fatal("unexpected rollback or drift")
	}
	install(rollback, 0)
	send(read())
}

func TestSingleWriter(t *testing.T) {
	// This process has no grant or memory of the attempted replacement.
	// The parent passes only a fresh observation and the writer generation.
	if os.Getenv("ACL_TEST_RECOVER") == "1" {
		var obs recoveryObservation
		if err := json.NewDecoder(os.Stdin).Decode(&obs); err != nil {
			t.Fatal(err)
		}
		dir := os.Getenv("ACL_TEST_CHECKPOINT")
		rollback := checkSavedState(t, dir, obs, "candidate")
		checkSavedLiveReport(t, context.Background(), dir, obs)
		if err := json.NewEncoder(os.Stdout).Encode(rollback); err != nil {
			t.Fatal(err)
		}
		return
	}
	runWriter(t, writerSetup{})
}

func TestCounterApproval(t *testing.T) {
	runWriter(t, writerSetup{Twins: true})
}

type recoveryObservation struct {
	Live       liveReading
	Generation uint64
}

func checkSavedState(t *testing.T, dir string, obs recoveryObservation, want string) []byte {
	t.Helper()
	load := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	raw := load("fence")
	ambiguous := bytes.Replace(raw, []byte("{"), []byte(`{"generation":0,`), 1)
	var fence ReadbackFence
	if err := json.Unmarshal(ambiguous, &fence); err == nil {
		t.Fatal("accepted conflicting journal generations")
	}
	if err := json.Unmarshal(raw, &fence); err != nil {
		t.Fatal(err)
	}
	rollback := load("rollback")
	got, err := fence.CheckRecovery(obs.Live.Namespace, obs.Generation, load("previous"), load("transaction"), rollback, obs.Live.Listing)
	if err != nil || got != want {
		t.Fatal("readback", got, want, err)
	}
	return rollback
}

func runWriter(t *testing.T, mode writerSetup) {
	if testing.Short() {
		t.Skip("requires Linux namespaces and Rattle")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--", exe, "-test.run=^TestKernelChild$")
	cmd.Env = append(os.Environ(), "ACL_TEST_PARENT="+parent, "ACL_TEST_ENDPOINT=live-acl", "LC_ALL=C")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		in.Close()
		io.Copy(io.Discard, out)
		if err := cmd.Wait(); err != nil {
			t.Error("namespace child", err)
		}
	}()
	enc, dec := json.NewEncoder(in), json.NewDecoder(out)
	if err := enc.Encode(mode); err != nil {
		t.Fatal(err)
	}
	live := LiveFiles{exampleFiles(t), t.TempDir() + "/listing", 8}
	write := func(path string, b []byte) {
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	listing := func() liveReading {
		var b liveReading
		if e := dec.Decode(&b); e != nil {
			t.Fatal("listing", e)
		}
		return b
	}
	if mode.Events != "" {
		checkLiveEvents(t, ctx, mode.Events, live, write, listing, enc)
		return
	}
	candidate := livePolicy(t)
	previous := oldPolicy(t, mode.Twins)
	write(live.Current, previous)
	write(live.Candidate, candidate)
	before := listing()
	write(live.Running, before.Listing)
	operator := func(exceptions []byte) []byte {
		return encodeTest(t, object{"exceptions": json.RawMessage(exceptions), "management": []object{}, "forbidden": []object{}})
	}
	write(live.Operator, operator([]byte("[]")))
	denied, e := VerifyLive(ctx, "..", live, DefaultBudget)
	var rejection *Rejection
	var report struct{ Violations map[string]Witness }
	if !errors.As(e, &rejection) || rejection.Code != 1 || denied.g != nil || json.Unmarshal(rejection.Report, &report) != nil {
		t.Fatal("expected unauthorized access", e)
	}
	w, ok := report.Violations["unauthorized"]
	if !ok || w.Dport < 42001 || w.Dport > 42002 {
		t.Fatal("missing boundary witness", w)
	}
	all, e := parsePolicies(snapshot{current: previous, candidate: candidate}, true)
	if e != nil {
		t.Fatal(e)
	}
	at := point{0x7f000002, 0x7f000001, 44000, uint64(w.Dport)}
	if !reflect.DeepEqual(w, witness("udp", at, all.classify("udp", at))) {
		t.Fatal("witness mismatch", w)
	}
	// The fixture operator now grants exactly the exception under test.
	authorized := operator(candidate)
	write(live.Operator, authorized)
	exact, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := VerifyLiveCounters(ctx, "..", live, before.Namespace, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode("refresh"); err != nil {
		t.Fatal(err)
	}
	after := listing()
	if after.Namespace != before.Namespace || bytes.Equal(before.Listing, after.Listing) {
		t.Fatal("expected traffic in the same namespace")
	}
	fresh := live
	fresh.Running = t.TempDir() + "/fresh"
	write(fresh.Running, after.Listing)
	if tx, e := exact.Consume(ctx, fresh, exact.Report()); e == nil || e.Error() != "stale approval" || tx != nil {
		t.Fatal("v1 accepted drift", e)
	}
	if tx, e := exact.Consume(ctx, live, exact.Report()); e == nil || tx != nil {
		t.Fatal("reused failed v1 grant")
	}
	if mode.Twins {
		checkDrift(t, ctx, live, before, after, exact.Report(), grant.Report())
	}
	type outcome struct {
		tx    []byte
		audit CounterAudit
		err   error
	}
	results := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func(a CounterApproval) {
			tx, audit, e := a.Consume(ctx, fresh, after.Namespace, a.Report())
			results <- outcome{tx, audit, e}
		}(grant)
	}
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || a.tx == nil || a.audit != (CounterAudit{digest(before.Listing), digest(after.Listing)}) || b.err == nil || b.tx != nil {
		t.Fatal("expected one transaction and both raw digests", a.audit, a.err, b.err)
	}
	if again, _, e := grant.Consume(ctx, fresh, after.Namespace, grant.Report()); e == nil || again != nil {
		t.Fatal("grant reused")
	}
	fence, err := NewReadbackFence(after.Namespace, fresh.Generation, after.Listing, a.tx)
	if err != nil {
		t.Fatal(err)
	}
	old, err := expectedBatch(previous)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write(dir+"/fence", encodeTest(t, fence))
	write(dir+"/previous", after.Listing)
	write(dir+"/transaction", a.tx)
	write(dir+"/rollback", old)
	// The historical report belongs to the original listing, not the
	// refreshed counter snapshot that fences recovery.
	write(dir+"/current", previous)
	write(dir+"/candidate", candidate)
	write(dir+"/operator", authorized)
	write(dir+"/verified", before.Listing)
	write(dir+"/report", grant.Report())
	checkSavedState(t, dir, recoveryObservation{after, fresh.Generation}, "previous")
	if err := enc.Encode(a.tx); err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode("recover"); err != nil {
		t.Fatal(err)
	}
	installed := listing()
	reader := exec.CommandContext(ctx, exe, "-test.run=^TestSingleWriter$")
	reader.Env = append(os.Environ(), "ACL_TEST_RECOVER=1", "ACL_TEST_CHECKPOINT="+dir)
	reader.Stdin = bytes.NewReader(encodeTest(t, recoveryObservation{installed, fresh.Generation}))
	data, err := reader.CombinedOutput()
	var rollback []byte
	if err != nil || json.NewDecoder(bytes.NewReader(data)).Decode(&rollback) != nil || !bytes.Equal(rollback, old) {
		t.Fatalf("fresh recovery reader: %v %s", err, data)
	}
	if side, err := fence.CheckRecovery(installed.Namespace, fresh.Generation, after.Listing, a.tx, a.tx, installed.Listing); err == nil || side != "" {
		t.Fatal("accepted candidate as rollback", side)
	}
	third := bytes.Replace(installed.Listing, []byte("42002"), []byte("42003"), 1)
	if _, err := decodeTable(third, true); err != nil || bytes.Equal(third, installed.Listing) {
		t.Fatal("third policy fixture", err)
	}
	if side, err := fence.CheckRecovery(installed.Namespace, fresh.Generation, after.Listing, a.tx, rollback, third); err == nil || side != "" {
		t.Fatal("unexpected third policy", side)
	}
	if err := enc.Encode(rollback); err != nil {
		t.Fatal(err)
	}
	restored := listing()
	checkSavedState(t, dir, recoveryObservation{restored, fresh.Generation}, "previous")
	checkSavedLiveReport(t, ctx, dir, recoveryObservation{restored, fresh.Generation})
	if tx, _, err := grant.Consume(ctx, fresh, after.Namespace, grant.Report()); err == nil || tx != nil {
		t.Fatal("historical recheck revived the spent grant")
	}
	if restored.Namespace != before.Namespace || CheckReadback(old, restored.Listing) != nil {
		t.Fatal("rollback")
	}
	t.Logf("one writer, UDP witness %d and ports 42000..42003 checked on the old, candidate and restored policies", w.Dport)
}
