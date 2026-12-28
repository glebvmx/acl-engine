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

// TestKernelChild alone owns this fresh namespace, including both live
// snapshots. The parent can request a new listing and supply one batch.
func serveLiveACL(t *testing.T, run command, ns string) {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	read := func() []byte {
		current, err := os.Readlink("/proc/self/ns/net")
		if err != nil || current != ns {
			t.Fatal("namespace changed")
		}
		return run(nil, "nft", "-nj", "list", "ruleset")
	}
	candidate := livePolicy(t)
	empty := []byte("[]")
	policies, err := parsePolicies(snapshot{current: empty, candidate: candidate}, true)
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
			idx := len(policies[side]) // final unmatched counter
			if r != nil {
				idx = r.index
			}
			before := packetCount(t, read, idx)
			got := localUDP(t, probeSource, 44000, loopback, port)
			if got != packetSource(probeSource, 44000, allows(r)) || packetCount(t, read, idx) != before+1 {
				t.Fatalf("policy %d port %d counter %d peer %q", side, port, idx, got)
			}
		}
	}
	run(nil, "ip", "link", "set", "lo", "up")
	old := batch(empty)
	install(old, 0)
	before := read()
	if err := enc.Encode(before); err != nil {
		t.Fatal(err)
	}
	var request string
	if dec.Decode(&request) != nil || request != "refresh" || enc.Encode(read()) != nil {
		t.Fatal("refresh")
	}
	var tx []byte
	if dec.Decode(&tx) != nil || !bytes.Equal(tx, batch(candidate)) || !bytes.Equal(before, read()) {
		t.Fatal("unexpected transaction or drift")
	}
	install(tx, 1)
	install(old, 0)
	if err := enc.Encode(read()); err != nil {
		t.Fatal(err)
	}
}

func TestSingleWriter(t *testing.T) {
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
	live := LiveFiles{exampleFiles(t), t.TempDir() + "/listing", 8}
	write := func(path string, b []byte) {
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	listing := func() []byte {
		var b []byte
		if e := dec.Decode(&b); e != nil {
			t.Fatal("listing", e)
		}
		return b
	}
	candidate := livePolicy(t)
	write(live.Candidate, candidate)
	write(live.Running, listing())
	operator := func(exceptions []byte) {
		write(live.Operator, encodeTest(t, object{"exceptions": json.RawMessage(exceptions), "management": []object{}, "forbidden": []object{}}))
	}
	operator([]byte("[]"))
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
	all, e := parsePolicies(snapshot{current: []byte("[]"), candidate: candidate}, true)
	if e != nil {
		t.Fatal(e)
	}
	at := point{0x7f000002, 0x7f000001, 44000, uint64(w.Dport)}
	if !reflect.DeepEqual(w, witness("udp", at, all.classify("udp", at))) {
		t.Fatal("witness mismatch", w)
	}
	// The fixture operator now grants exactly the exception under test.
	operator(candidate)
	grant, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode("refresh"); err != nil {
		t.Fatal(err)
	}
	write(live.Running, listing())
	tx, err := grant.Consume(ctx, live, grant.Report())
	if err != nil {
		t.Fatal(err)
	}
	if again, e := grant.Consume(ctx, live, grant.Report()); e == nil || again != nil {
		t.Fatal("grant reused")
	}
	if err := enc.Encode(tx); err != nil {
		t.Fatal(err)
	}
	old, err := expectedBatch([]byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReadback(old, listing()); err != nil {
		t.Fatal("rollback", err)
	}
	t.Logf("one writer, UDP witness %d and ports 42000..42003 checked on the old, candidate and restored policies", w.Dport)
}
