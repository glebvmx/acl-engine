// SPDX-License-Identifier: Apache-2.0

package control_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

// The supervisor must have witnessed the pre-submission barrier and reaped
// that writer. A filename alone cannot establish that a batch was never sent.
type interruption struct {
	Point   string
	Trusted string
}

func (s interruption) archive() string { return "interrupted-" + s.Trusted }

// Call under the exclusive writer lock in a private directory. An archived
// record makes repeated observation idempotent, without overwriting evidence.
func (s interruption) locate(dir string) (string, checkpoint, error) {
	b, err := hex.DecodeString(s.Trusted)
	if !slices.Contains(earlyPoints, s.Point) || err != nil || len(b) != 32 {
		return "", checkpoint{}, errors.New("untrusted interruption")
	}
	expected := "pending"
	if s.Point == "before-rename" {
		expected = "pending.tmp"
	}
	var name string
	for _, n := range []string{"pending.tmp", "pending", s.archive()} {
		info, err := os.Lstat(filepath.Join(dir, n))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", checkpoint{}, err
		}
		if !info.Mode().IsRegular() || name != "" || n != expected && n != s.archive() {
			return "", checkpoint{}, errors.New("conflicting journal")
		}
		name = n
	}
	if name == "" {
		return "", checkpoint{}, errors.New("missing journal")
	}
	c, err := readJournal(filepath.Join(dir, name), s.Trusted)
	return name, c, err
}

func checkUnresolvedRecords(t *testing.T, raw []byte) {
	for _, tc := range []struct {
		name, barrier string
		tmp, pending  []byte
	}{
		{"empty-temp", "before-rename", []byte{}, nil},
		{"truncated-temp", "before-rename", raw[:len(raw)/2], nil},
		{"altered-temp", "before-rename", append(bytes.Clone(raw), ' '), nil},
		{"temp-and-pending", "before-rename", raw, raw},
		{"pending-at-wrong-barrier", "before-rename", nil, raw},
		{"temp-at-wrong-barrier", "before-dir-sync", raw, nil},
		{"unconfirmed-submit", "after-readback", nil, raw},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string][]byte{"pending.tmp": tc.tmp, "pending": tc.pending}
			for name, data := range files {
				if data != nil {
					must(t, os.WriteFile(filepath.Join(dir, name), data, 0600))
				}
			}
			event := interruption{tc.barrier, pin(raw)}
			if _, _, err := event.locate(dir); err == nil {
				t.Fatal("unresolved record accepted")
			}
			if err := persistThen(dir, raw, "", func(checkpoint) {
				t.Fatal("submitted with unresolved journal")
			}); err == nil {
				t.Fatal("overwrote unresolved record")
			}
			for name, data := range files {
				path := filepath.Join(dir, name)
				if data == nil {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("created unexpected record", name)
					}
				} else if !bytes.Equal(read(t, path), data) {
					t.Fatal("lost evidence", name)
				}
			}
		})
	}
}

// Called only after CheckRecovery has validated the exact listing grammar.
// Compare anonymous counters including the fragment guard and the fallback.
func compareBaseline(t *testing.T, before, after []byte) {
	t.Helper()
	type totals struct{ Packets, Bytes uint64 }
	counters := func(data []byte) []totals {
		var listing struct {
			Ops []struct {
				Rule struct {
					Expr []struct{ Counter *totals }
				}
			} `json:"nftables"`
		}
		must(t, json.Unmarshal(data, &listing))
		var values []totals
		for _, op := range listing.Ops {
			for _, e := range op.Rule.Expr {
				if e.Counter != nil {
					values = append(values, *e.Counter)
				}
			}
		}
		return values
	}
	a, b := counters(before), counters(after)
	if len(a) != 4 || len(b) != 4 || !slices.Equal(handles(t, before), handles(t, after)) {
		t.Fatal("previous table identity changed")
	}
	for i := range a {
		if b[i].Packets < a[i].Packets || b[i].Bytes < a[i].Bytes {
			t.Fatal("counter regression", i)
		}
	}
}

// Fresh observer in the writer's directory and network namespace. The
// supervisor holds the recovered lock. This worker has no submit callback.
func reconcileWorker(t *testing.T, ctx context.Context) {
	requireRouter(t)
	lockWriter(t, false)
	var event interruption
	must(t, json.NewDecoder(os.Stdin).Decode(&event))
	name, c, err := event.locate(".")
	must(t, err)
	boot, ns, now := bootID(t), namespace(t), listing(t, ctx)
	side, err := c.observe(boot, ns, generation, now)
	if err != nil || side != "previous" {
		t.Fatal("unresolved pre-submission state", side, err)
	}
	compareBaseline(t, c.Previous, now)
	for _, bad := range []struct {
		boot    string
		ns, gen uint64
	}{{boot + "-old", ns, generation}, {boot, ns + 1, generation}, {boot, ns, generation + 1}} {
		if _, err := c.observe(bad.boot, bad.ns, bad.gen, now); err == nil {
			t.Fatal("accepted stale authority")
		}
	}
	changed := c
	changed.Rollback = c.Transaction
	if _, err := changed.observe(boot, ns, generation, now); err == nil {
		t.Fatal("accepted wrong rollback")
	}

	if name != event.archive() {
		must(t, os.Rename(name, event.archive()))
	}
	dir, err := os.Open(".")
	must(t, err)
	defer dir.Close()
	must(t, dir.Sync())
	if _, err := readJournal(event.archive(), event.Trusted); err != nil {
		t.Fatal("lost archived checkpoint", err)
	}
	must(t, json.NewEncoder(os.Stdout).Encode(name))
}

func resumeInterrupted(t *testing.T, ctx context.Context, parent *os.File, point, trusted string, before snapshot, baseline []byte, probe tcpProbe, enc *json.Encoder, dec *json.Decoder) {
	event := interruption{point, trusted}
	want := "pending"
	if point == "before-rename" {
		want = "pending.tmp"
	}
	for i := 0; i < 2; i++ {
		reader, in, out := childProcess(t, ctx, "reconcile", ".", parent)
		must(t, in.Encode(event))
		var name string
		must(t, out.Decode(&name))
		must(t, reader.Wait())
		if name != want {
			t.Fatal("unexpected record on restart", name, want)
		}
		want = event.archive()
	}
	now := listing(t, ctx)
	must(t, acl.CheckReadback(baseline, now))
	compareBaseline(t, before.Listing, now)
	must(t, enc.Encode(snapshot{namespace(t), now}))
	var refresh string
	must(t, dec.Decode(&refresh))
	if refresh != "fresh-approval" {
		t.Fatal("expected a new grant")
	}
	probe(2222, true)
	probe(2223, true)
	fresh := snapshot{namespace(t), listing(t, ctx)}
	must(t, acl.CheckReadback(baseline, fresh.Listing))
	compareBaseline(t, now, fresh.Listing)
	for _, idx := range []int{4, 5} {
		if rulePackets(t, fresh.Listing, idx) <= rulePackets(t, now, idx) {
			t.Fatal("lost service counter after restart", idx)
		}
	}
	must(t, enc.Encode(fresh))

	// An independent decision at the next generation, never a replay.
	var tx []byte
	must(t, dec.Decode(&tx))
	c := prepare(t, ctx, fresh, tx, baseline, generation+1)
	raw, err := json.Marshal(c)
	must(t, err)
	sent := 0
	must(t, persistThen(".", raw, "", func(saved checkpoint) {
		sent++
		install(t, ctx, saved.Transaction)
	}))
	if sent != 1 {
		t.Fatal("expected exactly one fresh operation")
	}
	active := reload(t, pin(raw))
	if side, err := active.observe(bootID(t), namespace(t), generation+1, listing(t, ctx)); err != nil || side != "candidate" {
		t.Fatal("fresh operation not installed", side, err)
	}
	checkServiceDrop(t, ctx, tx, probe)
	install(t, ctx, active.Rollback)
	probe(2222, true)
	probe(2223, true)
	restored := listing(t, ctx)
	if side, err := active.observe(bootID(t), namespace(t), generation+1, restored); err != nil || side != "previous" {
		t.Fatal("fresh operation rollback", side, err)
	}
	if _, err := readJournal(event.archive(), trusted); err != nil {
		t.Fatal("checkpoint lost after fresh grant", err)
	}
	must(t, enc.Encode(restored))
}

func authorizeFresh(t *testing.T, ctx context.Context, live acl.LiveFiles, ns uint64, batch []byte, spent acl.CounterApproval, in *json.Encoder, out *json.Decoder) {
	if tx, _, err := spent.Consume(ctx, live, ns, spent.Report()); tx != nil || err == nil || err.Error() != "no unspent approval" {
		t.Fatal("old approval available after writer death", err)
	}
	dir := t.TempDir()
	capture := func(name string) []byte {
		var s snapshot
		must(t, out.Decode(&s))
		if s.NS != ns {
			t.Fatal("namespace changed during restart")
		}
		live.Running = filepath.Join(dir, name)
		must(t, os.WriteFile(live.Running, s.Listing, 0600))
		return s.Listing
	}
	live.Generation++
	before := capture("before")
	grant, err := acl.VerifyLiveCounters(ctx, "..", live, ns, acl.DefaultBudget)
	must(t, err)
	must(t, in.Encode("fresh-approval"))
	after := capture("after")
	tx, audit, err := grant.Consume(ctx, live, ns, grant.Report())
	must(t, err)
	if !bytes.Equal(tx, batch) || audit.VerifiedSHA256 != pin(before) || audit.RefreshedSHA256 != pin(after) || bytes.Equal(before, after) {
		t.Fatal("missing fresh authorization")
	}
	if retry, _, err := grant.Consume(ctx, live, ns, grant.Report()); retry != nil || err == nil {
		t.Fatal("reused fresh authorization")
	}
	must(t, in.Encode(tx))
}
