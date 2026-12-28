// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func fixtureRule(proto, src, dst string, port int) object {
	return object{"action": "permit", "protocol": proto, "src": src, "dst": dst, "sport": []int{0, 65535}, "dport": []int{port, port}}
}
func edgeFiles(t testing.TB, n int) Files {
	t.Helper()
	management := fixtureRule("tcp", "198.51.100.40/32", "10.0.0.5/32", 22)
	guest := fixtureRule("tcp", "192.168.50.17/32", "10.0.0.5/32", 22)
	deny := fixtureRule("tcp", "192.168.50.17/32", "10.0.0.5/32", 22)
	deny["action"] = "deny"
	https := fixtureRule("tcp", "198.51.100.0/24", "192.0.2.10/32", 443)
	dns := fixtureRule("udp", "203.0.113.0/24", "192.0.2.53/32", 53)
	old := []object{management}
	for port := 9998 + n; port >= 10000; port-- {
		old = append(old, fixtureRule("udp", "0.0.0.0/0", "192.0.2.80/32", port))
	}
	next := append(slices.Clone(old[:46]), deny)
	next = append(next, old[46:min(n, MaxRules-3)]...)
	next = append(next, https, dns)
	op := object{"management": []object{management}, "exceptions": []object{guest, https, dns}, "forbidden": []object{guest}}
	dir := t.TempDir()
	write := func(name string, value any) string {
		file := filepath.Join(dir, name+".json")
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	return Files{write("current", old), write("approved", next), write("operator", op)}
}

type kernelCase struct {
	Old, Next []byte
	Traffic   bool
}

func checkKernel(t *testing.T, ctx context.Context, tx []byte, files Files) {
	t.Helper()
	exerciseKernel(t, ctx, tx, files, false)
}
func exerciseKernel(t *testing.T, ctx context.Context, tx []byte, files Files, traffic bool) {
	t.Helper()
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := fingerprint(ctx, files)
	if err != nil {
		t.Fatal(err)
	}
	old, err := expectedBatch(snapshot.current)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := expectedBatch(snapshot.candidate)
	if err != nil || !bytes.Equal(expected, tx) {
		t.Fatal("batch differs from actual candidate", err)
	}
	payload, err := json.Marshal(kernelCase{old, tx, traffic})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--", exe, "-test.run=^TestKernelChild$", "-test.v")
	cmd.Env = append(os.Environ(), "ACL_TEST_PARENT="+parent, "LC_ALL=C")
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("Failed batch preserved original table")) {
		t.Fatalf("isolated transaction: %v %s", err, output)
	}
	t.Logf("%s", output)
}

func TestKernelChild(t *testing.T) {
	parent := os.Getenv("ACL_TEST_PARENT")
	if parent == "" {
		return
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || ns == parent || os.Geteuid() != 0 {
		t.Fatal("expected a separate network namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run := func(input []byte, args ...string) []byte {
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stdin = bytes.NewReader(input)
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", args, err, data)
		}
		return data
	}
	var links []struct {
		Name      string   `json:"ifname"`
		Type      string   `json:"link_type"`
		Address   string   `json:"address"`
		State     string   `json:"operstate"`
		Flags     []string `json:"flags"`
		Addresses []any    `json:"addr_info"`
	}
	if json.Unmarshal(run(nil, "ip", "-j", "addr", "show"), &links) != nil || len(links) < 1 || len(links) > 2 {
		t.Fatal("unexpected namespace links")
	}
	for i, link := range links {
		if link.Name != []string{"lo", "tunl0"}[i] || link.Type != []string{"loopback", "ipip"}[i] || link.Address != []string{"00:00:00:00:00:00", "0.0.0.0"}[i] || link.State != "DOWN" || slices.Contains(link.Flags, "UP") || len(link.Addresses) > 0 {
			t.Fatal("configured network namespace")
		}
	}
	for _, af := range []string{"-4", "-6"} {
		if string(bytes.TrimSpace(run(nil, "ip", af, "-j", "route", "list", "table", "all"))) != "[]" {
			t.Fatal("configured routes")
		}
	}
	if len(bytes.TrimSpace(run(nil, "nft", "list", "tables"))) != 0 {
		t.Fatal("nonempty firewall")
	}
	var spec kernelCase
	if err = json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		t.Fatal(err)
	}
	list := func() []byte { return run(nil, "nft", "-nj", "list", "table", "ip", "rattle_acl") }
	apply := func(tx []byte) int {
		run(tx, "nft", "-j", "-f", "-")
		return compareListing(t, tx, list())
	}
	old := apply(spec.Old)
	before := list()
	var broken struct {
		Ops []object `json:"nftables"`
	}
	if err = json.Unmarshal(spec.Next, &broken); err != nil {
		t.Fatal(err)
	}
	broken.Ops[len(broken.Ops)-1]["add"].(object)["rule"].(object)["chain"] = "missing_chain"
	raw, err := json.Marshal(broken)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "nft", "-j", "-f", "-")
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err == nil || !bytes.Contains(out, []byte("No such file or directory")) {
		t.Fatalf("unexpected batch result %v %s", err, out)
	}
	if !bytes.Equal(list(), before) {
		t.Fatal("failed transaction changed original table")
	}
	next := apply(spec.Next)
	if spec.Traffic {
		sendTraffic(t, ctx, list)
	}
	if apply(spec.Old) != old {
		t.Fatal("rollback mismatch")
	}
	t.Logf("Failed batch preserved original table, verified %d -> %d -> %d", old, next, old)
}

func compareListing(t *testing.T, tx, listing []byte) int {
	t.Helper()
	var want, got struct {
		Ops []object `json:"nftables"`
	}
	if json.Unmarshal(tx, &want) != nil || json.Unmarshal(listing, &got) != nil || len(got.Ops) != len(want.Ops) || len(got.Ops) < 5 || got.Ops[0]["metainfo"] == nil {
		t.Fatal("unexpected listing")
	}
	for i, entity := range got.Ops[1:] {
		kind := "rule"
		if i == 0 {
			kind = "table"
		} else if i == 1 {
			kind = "chain"
		}
		body, ok := entity[kind].(object)
		if !ok {
			t.Fatal("unexpected entity")
		}
		if n, ok := body["handle"].(float64); !ok || n < 0 {
			t.Fatal("missing kernel handle")
		}
		delete(body, "handle")
		if kind == "rule" {
			for _, v := range body["expr"].([]any) {
				item := v.(object)
				if cnt, ok := item["counter"]; ok {
					if !reflect.DeepEqual(cnt, object{"packets": float64(0), "bytes": float64(0)}) {
						t.Fatal("unexpected counter", cnt)
					}
					item["counter"] = nil
				}
			}
		}
		if !reflect.DeepEqual(want.Ops[i+1]["add"], entity) {
			t.Fatalf("readback mismatch at %d: %v", i, entity)
		}
	}
	return len(got.Ops) - 5
}
