// SPDX-License-Identifier: Apache-2.0

package control_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	acl "github.com/glebvmx/rattle-acl-engine/control"
)

// The supervisor holds the trusted generation and recovery authority. Neither
// the interrupted writer nor the checkpoint can issue a new grant.
const generation = 7

type checkpoint struct {
	Boot        string
	Fence       acl.ReadbackFence
	Previous    []byte
	Transaction []byte
	Rollback    []byte
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}

func bootID(t *testing.T) string {
	id := strings.TrimSpace(string(read(t, "/proc/sys/kernel/random/boot_id")))
	if len(id) != 36 {
		t.Fatal("missing boot identity")
	}
	return id
}

func pin(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// The consumer limits the entire encoded journal, including base64 expansion.
// Check before creating any record and use the same bound on recovery.
const journalLimit = 1 << 20

var errOversized = errors.New("oversized journal")

// Callers hold the writer lock in a dedicated directory. A directory sync
// failure can leave a visible record, but cannot authorize submission.
func persistThen(dir string, data []byte, fault string, submit func(checkpoint)) error {
	return persistAt(dir, data, fault, nil, submit)
}

// barrier runs while the writer still holds its lock, before the record
// is durable. A process killed at either barrier cannot run deferred cleanup.
func persistAt(dir string, data []byte, fault string, barrier func(string), submit func(checkpoint)) error {
	if len(data) > journalLimit {
		return errOversized
	}
	trusted := pin(data)
	if _, err := restore(data, trusted); err != nil {
		return err
	}
	path := filepath.Join(dir, "pending")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("unresolved journal")
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp)
		}
	}()
	if fault == "write" {
		_, err = f.Write(data[:len(data)/2])
		if err == nil {
			err = syscall.ENOSPC
		}
	} else {
		_, err = f.Write(data)
	}
	if err == nil {
		if fault == "file-sync" {
			err = syscall.EIO
		} else {
			err = f.Sync()
		}
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if fault == "rename" {
		return syscall.EIO
	}
	if barrier != nil {
		barrier("before-rename")
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true // A later pending.tmp is a different, unresolved record.
	if barrier != nil {
		barrier("before-dir-sync")
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if fault == "dir-sync" {
		return syscall.EIO
	}
	if err := d.Sync(); err != nil {
		return err
	}
	saved, err := readPending(dir, trusted)
	if err != nil {
		return err
	}
	submit(saved)
	return nil
}

func restore(data []byte, trusted string) (checkpoint, error) {
	var c checkpoint
	if pin(data) != trusted {
		return c, fmt.Errorf("checkpoint digest mismatch")
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return checkpoint{}, err
	}
	// The writer always uses json.Marshal. Keep the journal's padding
	// allowance, but reject missing, duplicate or unexpected fields even
	// when the caller has pinned this exact malformed record.
	raw, err := json.Marshal(c)
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), raw) || c.Boot == "" ||
		len(c.Previous) == 0 || len(c.Transaction) == 0 || len(c.Rollback) == 0 ||
		pin(c.Previous) != c.Fence.PreviousSHA256 || pin(c.Transaction) != c.Fence.TransactionSHA256 {
		return checkpoint{}, errors.New("invalid checkpoint")
	}
	return c, nil
}

func readJournal(path, trusted string) (checkpoint, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return checkpoint{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return checkpoint{}, errors.New("invalid journal file")
	}
	data, err := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if err != nil {
		return checkpoint{}, err
	}
	if len(data) > journalLimit {
		return checkpoint{}, errOversized
	}
	return restore(data, trusted)
}

// After directory sync there must be one active journal. Even a broken
// link under the temporary name leaves the writer's state unresolved.
func readPending(dir, trusted string) (checkpoint, error) {
	path := filepath.Join(dir, "pending")
	if _, err := os.Lstat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		return checkpoint{}, errors.New("unresolved temporary journal")
	}
	return readJournal(path, trusted)
}

func reload(t *testing.T, trusted string) checkpoint {
	c, err := readPending(".", trusted)
	must(t, err)
	tampered := c
	tampered.Fence.Generation++
	bad, err := json.Marshal(tampered)
	must(t, err)
	if _, err := restore(bad, trusted); err == nil {
		t.Fatal("accepted changed checkpoint")
	}
	return c
}

func checkPendingConflict(t *testing.T, raw []byte) {
	for _, kind := range []string{"duplicate", "dangling", "fifo"} {
		t.Run(kind+"-after-rename", func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "pending")
			tmp := path + ".tmp"
			var before os.FileInfo
			// Simulate a conflicting directory entry at the last barrier.
			// Both names can even hold the same correctly pinned bytes.
			barrier := func(stage string) {
				if stage != "before-dir-sync" {
					return
				}
				switch kind {
				case "duplicate":
					must(t, os.WriteFile(tmp, raw, 0600))
				case "dangling":
					must(t, os.Symlink("absent", tmp))
				case "fifo":
					must(t, syscall.Mkfifo(tmp, 0600))
				}
				var err error
				before, err = os.Lstat(tmp)
				must(t, err)
			}
			submit := func(checkpoint) { t.Fatal("submitted with two journal entries") }
			if err := persistAt(dir, raw, "", barrier, submit); err == nil || before == nil {
				t.Fatal("missed conflict after rename", err)
			}
			if _, err := readPending(dir, pin(raw)); err == nil {
				t.Fatal("reloaded ambiguous journal")
			}
			if err := persistThen(dir, raw, "", submit); err == nil {
				t.Fatal("retried unresolved transaction")
			}
			after, err := os.Lstat(tmp)
			must(t, err)
			if !os.SameFile(before, after) || !bytes.Equal(read(t, path), raw) ||
				kind == "duplicate" && !bytes.Equal(read(t, tmp), raw) {
				t.Fatal("lost journal evidence")
			}
		})
	}
}

func TestRecoveryJournal(t *testing.T) {
	prev, next := []byte("before"), []byte("after")
	c := checkpoint{Boot: "test", Previous: prev, Transaction: next, Rollback: prev, Fence: acl.ReadbackFence{
		Namespace: 42, Generation: generation, PreviousSHA256: pin(prev), TransactionSHA256: pin(next),
	}}
	raw, err := json.Marshal(c)
	must(t, err)
	checkUnresolvedRecords(t, raw)
	checkPendingConflict(t, raw)
	t.Run("checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		wrong := c
		wrong.Transaction = prev
		mismatch, err := json.Marshal(wrong)
		must(t, err)
		for _, bad := range [][]byte{
			[]byte(`{}`), mismatch,
			bytes.Replace(raw, []byte(`"Boot":"test",`), nil, 1),
			bytes.Replace(raw, []byte(`"Boot":`), []byte(`"Boot":"test","Boot":`), 1),
		} {
			if err := persistThen(dir, bad, "", func(checkpoint) {
				t.Fatal("submitted invalid checkpoint")
			}); err == nil {
				t.Fatal("accepted malformed checkpoint", string(bad))
			}
		}
		target := filepath.Join(dir, "original")
		must(t, os.WriteFile(target, raw, 0600))
		must(t, os.Symlink(target, filepath.Join(dir, "symlink")))
		other := filepath.Join(dir, "other")
		must(t, os.WriteFile(other, raw, 0600))
		must(t, os.Link(other, filepath.Join(dir, "hardlink")))
		must(t, syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600))
		for _, name := range []string{"symlink", "hardlink", "fifo"} {
			done := make(chan error, 1)
			go func() {
				_, err := readJournal(filepath.Join(dir, name), pin(raw))
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("accepted journal alias or special file", name)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked on journal", name)
			}
		}
	})
	for _, point := range []string{"limit", "limit-plus-one", "write", "file-sync", "rename", "dir-sync"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "pending")
			data, fault, want := raw, point, error(syscall.EIO)
			switch point {
			case "limit", "limit-plus-one":
				data = append(bytes.Clone(raw), bytes.Repeat([]byte(" "), journalLimit-len(raw))...)
				fault, want = "", nil
				if point == "limit-plus-one" {
					data, want = append(data, ' '), errOversized
				}
			case "write":
				want = syscall.ENOSPC
			}
			calls := 0
			commit := func(saved checkpoint) {
				calls++
				if !bytes.Equal(saved.Transaction, next) || saved.Fence != c.Fence {
					t.Fatal("checkpoint changed during persistence")
				}
			}
			if err := persistThen(dir, data, fault, commit); !errors.Is(err, want) {
				t.Fatalf("expected %v, got %v", want, err)
			}
			if want == nil {
				if calls != 1 || !bytes.Equal(read(t, path), data) {
					t.Fatal("exact journal limit")
				}
				return
			}
			if point == "dir-sync" {
				if !bytes.Equal(read(t, path), data) {
					t.Fatal("expected visible record")
				}
				if err := persistThen(dir, data, "", commit); err == nil {
					t.Fatal("overwrote pending record")
				}
			} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published incomplete journal")
			}
			if calls != 0 {
				t.Fatal("submitted despite journal failure")
			}
			if point == "limit-plus-one" {
				must(t, os.WriteFile(path, data, 0600))
				if _, err := readJournal(path, pin(data)); !errors.Is(err, errOversized) {
					t.Fatal("accepted oversized journal", err)
				}
			}
		})
	}
}

func (c checkpoint) observe(boot string, ns, gen uint64, listing []byte) (string, error) {
	if boot != c.Boot {
		return "", fmt.Errorf("expired boot identity")
	}
	return c.Fence.CheckRecovery(ns, gen, c.Previous, c.Transaction, c.Rollback, listing)
}

func lockWriter(t *testing.T, available bool) {
	f, err := os.OpenFile("writer.lock", os.O_CREATE|os.O_RDWR, 0600)
	must(t, err)
	t.Cleanup(func() { f.Close() })
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if available {
		must(t, err)
	} else if err != syscall.EWOULDBLOCK {
		t.Fatal("expected lock contention", err)
	}
}

func namespace(t *testing.T) uint64 {
	var st syscall.Stat_t
	must(t, syscall.Stat("/proc/self/ns/net", &st))
	return st.Ino
}

func nft(t *testing.T, ctx context.Context, input []byte, args ...string) []byte {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	must(t, err)
	return out
}

func listing(t *testing.T, ctx context.Context) []byte {
	return nft(t, ctx, nil, "-nj", "list", "ruleset")
}

// CheckRecovery has validated the ordered policies and listing grammar.
// Keep the table, chain and rule handles, ignoring live traffic counters.
func handles(t *testing.T, raw []byte) []uint64 {
	var table struct {
		Entries []map[string]struct{ Handle uint64 } `json:"nftables"`
	}
	must(t, json.Unmarshal(raw, &table))
	var result []uint64
	for _, entry := range table.Entries[1:] {
		for _, object := range entry {
			result = append(result, object.Handle)
		}
	}
	return result
}

func install(t *testing.T, ctx context.Context, batch []byte) {
	nft(t, ctx, batch, "-j", "-f", "-")
	must(t, acl.CheckReadback(batch, listing(t, ctx)))
}

// The candidate has exactly one permit, followed by the counter for packets
// dropped by the chain policy. Check the full ruleset before using positions.
func candidatePackets(t *testing.T, ctx context.Context, tx []byte, index int) uint64 {
	raw := listing(t, ctx)
	must(t, acl.CheckReadback(tx, raw))
	return rulePackets(t, raw, index)
}

func rulePackets(t *testing.T, raw []byte, index int) uint64 {
	var table struct {
		Ops []struct {
			Rule struct {
				Expr []struct{ Counter *struct{ Packets uint64 } }
			}
		} `json:"nftables"`
	}
	must(t, json.Unmarshal(raw, &table))
	// The management permit follows metadata, table, chain and fragment guard.
	if len(table.Ops) > index {
		for _, expr := range table.Ops[index].Rule.Expr {
			if expr.Counter != nil {
				return expr.Counter.Packets
			}
		}
	}
	t.Fatal("missing rule counter", index)
	return 0
}

func checkServiceDrop(t *testing.T, ctx context.Context, tx []byte, probe tcpProbe) {
	probe(2222, true)
	before := candidatePackets(t, ctx, tx, 5)
	probe(2223, false)
	if candidatePackets(t, ctx, tx, 5) <= before {
		t.Fatal("missing default drop for TCP 2223")
	}
	probe(2222, true)
}

// Only the return link changes. A route blackhole on the router could also
// discard the inbound SYN during source validation, before the ACL sees it.
func checkReturnPath(t *testing.T, ctx context.Context, tx []byte, probe tcpProbe) {
	packets := func() uint64 { return candidatePackets(t, ctx, tx, 4) }
	const peer, sink = "192.0.2.2", "02:00:00:00:00:ff"
	neighbor := func() string {
		return managementIP(t, ctx, "neigh", "show", "to", peer, "dev", "mgmt0")
	}
	halfOpen := func() bool {
		b, err := exec.CommandContext(ctx, "ss", "-H", "-4tn", "state", "syn-recv",
			"src", "192.0.2.1", "sport", "=", ":2222", "dst", peer).Output()
		must(t, err)
		return len(bytes.TrimSpace(b)) > 0
	}
	probe(2222, true)
	if real := neighbor(); !strings.Contains(real, "lladdr ") || strings.Contains(real, sink) || halfOpen() {
		t.Fatal("unexpected initial peer state", real)
	}
	managementIP(t, ctx, "neigh", "replace", peer, "lladdr", sink, "nud", "permanent", "dev", "mgmt0")
	before := packets()
	probe(2222, false)
	if !strings.Contains(neighbor(), sink+" PERMANENT") || packets() <= before || !halfOpen() {
		t.Fatal("missing accepted traffic during return-path failure")
	}
	managementIP(t, ctx, "neigh", "del", peer, "dev", "mgmt0")
	probe(2222, true)
	must(t, acl.CheckReadback(tx, listing(t, ctx)))
}

// FD 3 pins the original network namespace even across a user namespace
// transition where /proc/<parent>/ns/net may be inaccessible.
func isolated(t *testing.T, ctx context.Context) {
	parent, err := os.Readlink("/proc/self/fd/3")
	must(t, err)
	if os.Geteuid() != 0 || !strings.HasPrefix(parent, "net:[") || parent == fmt.Sprintf("net:[%d]", namespace(t)) {
		t.Fatal("missing isolated network")
	}
	for _, af := range []string{"-4", "-6"} {
		if strings.TrimSpace(managementIP(t, ctx, af, "-j", "route", "list", "table", "all")) != "[]" {
			t.Fatal("nonempty routing table")
		}
	}
	var links []struct {
		Name      string `json:"ifname"`
		State     string `json:"operstate"`
		Addresses []any  `json:"addr_info"`
	}
	must(t, json.Unmarshal([]byte(managementIP(t, ctx, "-j", "addr", "show")), &links))
	if len(links) < 1 || len(links) > 2 || len(bytes.TrimSpace(nft(t, ctx, nil, "list", "tables"))) != 0 {
		t.Fatal("unexpected interfaces or existing rules")
	}
	for i, link := range links {
		if link.Name != []string{"lo", "tunl0"}[i] || link.State != "DOWN" || len(link.Addresses) > 0 {
			t.Fatal("configured network interface", link)
		}
	}
}

func killed(t *testing.T, cmd *exec.Cmd) {
	must(t, cmd.Process.Kill())
	if err := cmd.Wait(); err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("missing SIGKILL", err)
	}
}

func childProcess(t *testing.T, ctx context.Context, role, dir string, parent *os.File) (*exec.Cmd, *json.Encoder, *json.Decoder) {
	exe, err := os.Executable()
	must(t, err)
	args := []string{exe, "-test.run=^TestRecoveryConsumer$"}
	if role == "router" {
		args = append([]string{"unshare", "--user", "--map-root-user", "--net", "--"}, args...)
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = append(os.Environ(), "ACL_RECOVERY_ROLE="+role)
	cmd.Dir, cmd.Stderr, cmd.ExtraFiles = dir, os.Stderr, []*os.File{parent}
	in, err := cmd.StdinPipe()
	must(t, err)
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	t.Cleanup(func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
	return cmd, json.NewEncoder(in), json.NewDecoder(out)
}

type snapshot struct {
	NS      uint64
	Listing []byte
}

func prepare(t *testing.T, ctx context.Context, before snapshot, tx, rollback []byte, gen uint64) checkpoint {
	f, err := acl.NewReadbackFence(before.NS, gen, before.Listing, tx)
	must(t, err)
	c := checkpoint{bootID(t), f, before.Listing, tx, rollback}
	side, err := c.observe(bootID(t), namespace(t), gen, listing(t, ctx))
	if err != nil || side != "previous" {
		t.Fatal("preflight", side, err)
	}
	return c
}

var earlyPoints = []string{"before-rename", "before-dir-sync"}
var crashPoints = []string{"before-rename", "before-dir-sync", "after-sync", "before-readback", "after-readback"}
var journalFaults = []string{"write", "file-sync", "rename", "dir-sync"}

// Both the writer and the guest stop at a deterministic boundary. The
// supervisor gets a test barrier, never an acknowledgement of commit.
func submitUntil(t *testing.T, ctx context.Context, c checkpoint, point string, stop func()) {
	data, err := json.Marshal(c)
	must(t, err)
	if slices.Contains(earlyPoints, point) {
		barrier := func(stage string) {
			if stage == point {
				stop()
				t.Fatal("writer resumed after a crash barrier")
			}
		}
		must(t, persistAt(".", data, "", barrier, func(checkpoint) {
			t.Fatal("submission before the crash barrier")
		}))
		t.Fatal("missed persistence barrier", point)
	}
	if slices.Contains(journalFaults, point) {
		want := syscall.EIO
		if point == "write" {
			want = syscall.ENOSPC
		}
		err := persistThen(".", data, point, func(checkpoint) {
			t.Fatal("submission reached despite journal failure", point)
		})
		if !errors.Is(err, want) {
			t.Fatal("unexpected journal result", point, err)
		}
		return
	}
	must(t, persistThen(".", data, "", func(saved checkpoint) {
		switch point {
		case "after-sync":
			return
		case "before-readback":
			nft(t, ctx, saved.Transaction, "-j", "-f", "-")
		case "after-readback", "rollback-interrupt":
			install(t, ctx, saved.Transaction)
		default:
			t.Fatal("unknown crash point", point)
		}
	}))
}

func requireRouter(t *testing.T) {
	parent, err := os.Readlink("/proc/self/fd/3")
	must(t, err)
	router, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	must(t, err)
	if !strings.HasPrefix(parent, "net:[") || parent == router || router != fmt.Sprintf("net:[%d]", namespace(t)) {
		t.Fatal("writer isolation")
	}
}

func interruptedWriter(t *testing.T, ctx context.Context) {
	requireRouter(t)
	lockWriter(t, true)
	enc, dec := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	before := snapshot{namespace(t), listing(t, ctx)}
	must(t, enc.Encode(before))
	var refresh string
	must(t, dec.Decode(&refresh))
	if refresh != "refresh" {
		t.Fatal("expected refresh")
	}
	before = snapshot{namespace(t), listing(t, ctx)}
	must(t, enc.Encode(before))
	var point string
	must(t, dec.Decode(&point))
	var batches [2][]byte
	must(t, dec.Decode(&batches))
	c := prepare(t, ctx, before, batches[0], batches[1], generation)
	stop := func() {
		must(t, enc.Encode(point))
		// No commit acknowledgement or generation update before the crash.
		t.Fatal("unexpected confirmation", dec.Decode(new(string)))
	}
	submitUntil(t, ctx, c, point, stop)
	stop()
}

// The supervisor retains the writer lock and delegates one rollback attempt.
// A fresh observer after that attempt has no authority to repeat it.
type recoveryRequest struct {
	Trusted string
	Restore bool
}

func rollbackWorker(t *testing.T, ctx context.Context) {
	requireRouter(t)
	lockWriter(t, false)
	var req recoveryRequest
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	must(t, dec.Decode(&req))
	c := reload(t, req.Trusted)
	now := listing(t, ctx)
	if _, err := c.observe(bootID(t), namespace(t), generation+1, now); err == nil {
		t.Fatal("accepted stale generation during recovery")
	}
	side, err := c.observe(bootID(t), namespace(t), generation, now)
	must(t, err)
	if req.Restore {
		if side != "candidate" {
			t.Fatal("unexpected policy before rollback", side)
		}
		nft(t, ctx, c.Rollback, "-j", "-f", "-")
		must(t, enc.Encode("sent"))
		// Stop before readback or a durable acknowledgement.
		t.Fatal("missed rollback interruption", dec.Decode(new(string)))
	}
	if side != "previous" {
		t.Fatal("unresolved rollback", side)
	}
	must(t, acl.CheckReadback(c.Rollback, now))
	must(t, enc.Encode(side))
}

func interruptRollback(t *testing.T, ctx context.Context, parent *os.File, trusted string, probe tcpProbe) {
	worker, in, out := childProcess(t, ctx, "rollback", ".", parent)
	must(t, in.Encode(recoveryRequest{trusted, true}))
	var marker string
	must(t, out.Decode(&marker))
	if marker != "sent" {
		t.Fatal("rollback barrier", marker)
	}
	killed(t, worker)
	before := listing(t, ctx)
	probe(2222, true)
	probe(2223, true)
	reader, req, res := childProcess(t, ctx, "rollback", ".", parent)
	must(t, req.Encode(recoveryRequest{trusted, false}))
	must(t, res.Decode(&marker))
	must(t, reader.Wait())
	after := listing(t, ctx)
	if marker != "previous" || !slices.Equal(handles(t, before), handles(t, after)) ||
		rulePackets(t, after, 4) <= rulePackets(t, before, 4) || rulePackets(t, after, 5) <= rulePackets(t, before, 5) {
		t.Fatal("second recovery replaced the policy or lost service counters")
	}
}

func supervise(t *testing.T, ctx context.Context) {
	isolated(t, ctx)
	enc, dec := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	var point string
	must(t, dec.Decode(&point))
	var baseline, tx []byte
	must(t, dec.Decode(&baseline))
	install(t, ctx, baseline)
	probe := startManagement(t, ctx)
	probe(2222, true)
	probe(2223, true)
	parent := os.NewFile(3, "original-net")
	defer parent.Close()
	writer, in, out := childProcess(t, ctx, "writer", ".", parent)
	var before snapshot
	must(t, out.Decode(&before))
	lockWriter(t, false)
	must(t, enc.Encode(before))
	var refresh string
	must(t, dec.Decode(&refresh))
	probe(2222, true)
	must(t, in.Encode(refresh))
	must(t, out.Decode(&before))
	must(t, enc.Encode(before))
	must(t, dec.Decode(&tx))
	expected := prepare(t, ctx, before, tx, baseline, generation)
	data, err := json.Marshal(expected)
	must(t, err)
	must(t, in.Encode(point))
	must(t, in.Encode([2][]byte{tx, baseline}))
	var marker string
	must(t, out.Decode(&marker))
	if marker != point {
		t.Fatal("writer", marker)
	}
	lockWriter(t, false)
	killed(t, writer)
	lockWriter(t, true)
	if slices.Contains(earlyPoints, point) {
		resumeInterrupted(t, ctx, parent, point, pin(data), before, baseline, probe, enc, dec)
		return
	}
	if slices.Contains(journalFaults, point) {
		// Reconcile independently of the failed writer. Only a failed
		// directory sync leaves the renamed checkpoint visible.
		if point == "dir-sync" {
			expected = reload(t, pin(data))
		} else if _, err := os.Lstat("pending"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected pending checkpoint", point, err)
		}
		now := listing(t, ctx)
		side, err := expected.observe(bootID(t), namespace(t), generation, now)
		if err != nil || side != "previous" || !slices.Equal(handles(t, before.Listing), handles(t, now)) {
			t.Fatal("state changed on failed persistence", point, side, err)
		}
		probe(2222, true)
		probe(2223, true)
		after := listing(t, ctx)
		must(t, acl.CheckReadback(baseline, after))
		if !slices.Equal(handles(t, now), handles(t, after)) ||
			rulePackets(t, after, 4) <= rulePackets(t, now, 4) || rulePackets(t, after, 5) <= rulePackets(t, now, 5) {
			t.Fatal("lost baseline handles or service counters", point)
		}
		must(t, enc.Encode(after))
		return
	}
	saved := reload(t, pin(data))
	if point == "after-sync" {
		// Force real counter drift while the original policy is still live.
		probe(2222, true)
	}
	now := listing(t, ctx)
	side, err := saved.observe(bootID(t), namespace(t), generation, now)
	want := "candidate"
	if point == "after-sync" {
		want = "previous"
	}
	if err != nil || side != want {
		t.Fatal("installed revision", side, want, err)
	}
	if _, err := saved.observe(bootID(t), namespace(t), generation+1, now); err == nil {
		t.Fatal("accepted stale generation")
	}
	if side == "candidate" {
		checkServiceDrop(t, ctx, tx, probe)
		if point == "after-readback" {
			checkReturnPath(t, ctx, tx, probe)
		}
		if point == "rollback-interrupt" {
			interruptRollback(t, ctx, parent, pin(data), probe)
		} else {
			install(t, ctx, baseline)
		}
	} else {
		if !slices.Equal(handles(t, now), handles(t, before.Listing)) {
			t.Fatal("pre-submit handles changed")
		}
		if rulePackets(t, now, 4) <= rulePackets(t, before.Listing, 4) {
			t.Fatal("management packet counter did not advance")
		}
	}
	probe(2222, true)
	probe(2223, true)
	must(t, enc.Encode(listing(t, ctx)))
}

func TestRecoveryConsumer(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Linux namespaces and Rattle")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	switch os.Getenv("ACL_RECOVERY_ROLE") {
	case "peer":
		runManagementPeer(t)
		return
	case "writer":
		interruptedWriter(t, ctx)
		return
	case "rollback":
		rollbackWorker(t, ctx)
		return
	case "reconcile":
		reconcileWorker(t, ctx)
		return
	case "router":
		supervise(t, ctx)
		return
	case "boot":
		guestBoot(t, ctx)
		return
	case "":
	default:
		t.Fatal("unknown recovery role")
	}

	// A consumer using only the public control API. The operator protects
	// the probe service while the candidate drops a second TCP service.
	const management = `{"action":"permit","protocol":"tcp","src":"192.0.2.2/32","dst":"192.0.2.1/32","sport":[0,65535],"dport":[2222,2222]}`
	other := strings.ReplaceAll(management, "2222", "2223")
	dir := t.TempDir()
	write := func(name, contents string) string {
		path := dir + "/" + name
		must(t, os.WriteFile(path, []byte(contents), 0600))
		return path
	}
	current := write("current", "["+management+","+other+"]")
	operator := write("operator", `{"exceptions":[],"management":[`+management+`],"forbidden":[]}`)
	files := acl.Files{Current: current, Candidate: current, Operator: operator}
	a, err := acl.Verify(ctx, "..", files)
	must(t, err)
	baseline, err := a.Transaction(files)
	must(t, err)
	files.Candidate = write("candidate", "["+management+"]")
	offline, err := acl.Verify(ctx, "..", files)
	must(t, err)
	batch, err := offline.Transaction(files)
	must(t, err)
	points := append(slices.Clone(crashPoints), "rollback-interrupt")
	for _, point := range append(points, journalFaults...) {
		t.Run(point, func(t *testing.T) {
			parent, err := os.Open("/proc/self/ns/net")
			must(t, err)
			defer parent.Close()
			router, in, out := childProcess(t, ctx, "router", t.TempDir(), parent)
			must(t, in.Encode(point))
			must(t, in.Encode(baseline))
			var before snapshot
			must(t, out.Decode(&before))
			must(t, acl.CheckReadback(baseline, before.Listing))
			if point == "after-sync" {
				t.Run("large-listing", func(t *testing.T) {
					// 800 KiB is valid for the listing decoder but its base64
					// encoding alone exceeds the consumer's journal budget.
					const width = 800 << 10
					if len(before.Listing) > width {
						t.Fatal("unexpected fixture size")
					}
					padded := append(bytes.Clone(before.Listing), bytes.Repeat([]byte(" "), width-len(before.Listing))...)
					fence, err := acl.NewReadbackFence(before.NS, generation, padded, batch)
					must(t, err)
					c := checkpoint{bootID(t), fence, padded, batch, baseline}
					if side, err := c.observe(c.Boot, before.NS, generation, padded); err != nil || side != "previous" {
						t.Fatal("preflight", side, err)
					}
					raw, err := json.Marshal(c)
					must(t, err)
					dir := t.TempDir()
					if err := persistThen(dir, raw, "", func(checkpoint) { t.Fatal("oversized transaction submitted") }); !errors.Is(err, errOversized) {
						t.Fatal("journal limit", err)
					}
					if _, err := os.Stat(filepath.Join(dir, "pending")); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("oversized record saved")
					}
				})
			}
			live := acl.LiveFiles{Files: files, Generation: generation, Running: write("running", string(before.Listing))}
			grant, err := acl.VerifyLiveCounters(ctx, "..", live, before.NS, acl.DefaultBudget)
			must(t, err)
			must(t, in.Encode("refresh"))
			var fresh snapshot
			must(t, out.Decode(&fresh))
			if fresh.NS != before.NS {
				t.Fatal("router namespace changed")
			}
			live.Running = write("refresh", string(fresh.Listing))
			tx, audit, err := grant.Consume(ctx, live, fresh.NS, grant.Report())
			must(t, err)
			if audit.VerifiedSHA256 != pin(before.Listing) || audit.RefreshedSHA256 != pin(fresh.Listing) ||
				bytes.Equal(before.Listing, fresh.Listing) {
				t.Fatal("missing counter refresh")
			}
			if !bytes.Equal(batch, tx) {
				t.Fatal("different cold-start fixture")
			}
			must(t, in.Encode(tx))
			if slices.Contains(earlyPoints, point) {
				authorizeFresh(t, ctx, live, fresh.NS, batch, grant, in, out)
			}
			var restored []byte
			must(t, out.Decode(&restored))
			must(t, router.Wait())
			must(t, acl.CheckReadback(baseline, restored))
			if retry, _, err := grant.Consume(ctx, live, before.NS, grant.Report()); retry != nil || err == nil || err.Error() != "no unspent approval" {
				t.Fatal("expected spent approval after recovery", point, err)
			}
		})
	}
	if qemu := os.Getenv("ACL_QEMU"); qemu != "" {
		t.Run("power-cut", func(t *testing.T) {
			// Each guest uses independently checked offline fixtures and a
			// new disk. The namespace-specific live grants are never replayed.
			for _, point := range crashPoints {
				t.Run(point, func(t *testing.T) {
					powerCut(t, ctx, qemu, baseline, batch, point)
				})
			}
		})
	}
}
