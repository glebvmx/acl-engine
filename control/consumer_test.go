// SPDX-License-Identifier: Apache-2.0

package control_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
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

func (c checkpoint) save(t *testing.T) {
	data, err := json.Marshal(c)
	must(t, err)
	f, err := os.OpenFile("pending.tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, err)
	defer f.Close()
	_, err = f.Write(data)
	must(t, err)
	must(t, f.Sync())
	must(t, f.Close())
	must(t, os.Rename("pending.tmp", "pending"))
	d, err := os.Open(".")
	must(t, err)
	defer d.Close()
	must(t, d.Sync())
}

func restore(data []byte, trusted string) (checkpoint, error) {
	var c checkpoint
	if pin(data) != trusted {
		return c, fmt.Errorf("checkpoint digest mismatch")
	}
	err := json.Unmarshal(data, &c)
	return c, err
}

func reload(t *testing.T, trusted string) checkpoint {
	f, err := os.Open("pending")
	must(t, err)
	defer f.Close()
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	must(t, err)
	if len(data) > limit {
		t.Fatal("oversized journal")
	}
	c, err := restore(data, trusted)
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

func prepare(t *testing.T, ctx context.Context, before snapshot, tx, rollback []byte) checkpoint {
	f, err := acl.NewReadbackFence(before.NS, generation, before.Listing, tx)
	must(t, err)
	c := checkpoint{bootID(t), f, before.Listing, tx, rollback}
	side, err := c.observe(bootID(t), namespace(t), generation, listing(t, ctx))
	if err != nil || side != "previous" {
		t.Fatal("preflight", side, err)
	}
	return c
}

var crashPoints = []string{"after-sync", "before-readback", "after-readback"}

// Both the writer and the guest stop at a deterministic boundary. The
// supervisor gets a test barrier, never an acknowledgement of commit.
func submitUntil(t *testing.T, ctx context.Context, c checkpoint, point string) {
	c.save(t)
	switch point {
	case "after-sync":
		return
	case "before-readback":
		nft(t, ctx, c.Transaction, "-j", "-f", "-")
	case "after-readback":
		install(t, ctx, c.Transaction)
	default:
		t.Fatal("unknown crash point", point)
	}
}

func interruptedWriter(t *testing.T, ctx context.Context) {
	parent, err := os.Readlink("/proc/self/fd/3")
	must(t, err)
	router, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	must(t, err)
	if !strings.HasPrefix(parent, "net:[") || parent == router || router != fmt.Sprintf("net:[%d]", namespace(t)) {
		t.Fatal("writer isolation")
	}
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
	c := prepare(t, ctx, before, batches[0], batches[1])
	submitUntil(t, ctx, c, point)
	must(t, enc.Encode(point))
	// No commit acknowledgement or generation update before the crash.
	t.Fatal("unexpected confirmation", dec.Decode(new(string)))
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
	expected := prepare(t, ctx, before, tx, baseline)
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
		install(t, ctx, baseline)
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
	for _, point := range crashPoints {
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
			if _, _, err := grant.Consume(ctx, live, before.NS, grant.Report()); err == nil {
				t.Fatal("approval reused")
			}
			if !bytes.Equal(batch, tx) {
				t.Fatal("different cold-start fixture")
			}
			must(t, in.Encode(tx))
			var restored []byte
			must(t, out.Decode(&restored))
			must(t, router.Wait())
			must(t, acl.CheckReadback(baseline, restored))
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
