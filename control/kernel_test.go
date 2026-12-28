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

func edgeFiles(t testing.TB, n int) Files {
	t.Helper()
	docs := edgeSet(n, false)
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
	return Files{write("current", docs["current"]), write("approved", docs["approved"]), write("operator", docs["operator"])}
}

type kernelCase struct {
	Old, Next []byte
	Traffic   bool
	Mode      string
	Capture   string
}

func checkKernel(t *testing.T, ctx context.Context, tx []byte, files Files) {
	t.Helper()
	exerciseKernel(t, ctx, tx, files, false)
}
func exerciseKernel(t *testing.T, ctx context.Context, tx []byte, files Files, traffic bool, capture ...string) {
	t.Helper()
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
	spec := kernelCase{Old: old, Next: tx, Traffic: traffic}
	if len(capture) > 0 {
		spec.Capture = capture[0]
	}
	runIsolated(t, ctx, spec, "Failed batch preserved original table")
}
func runIsolated(t *testing.T, ctx context.Context, spec kernelCase, marker string) {
	t.Helper()
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", "--", exe, "-test.run=^TestKernelChild$", "-test.v")
	cmd.Env = append(os.Environ(), "ACL_TEST_PARENT="+parent, "LC_ALL=C")
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte(marker)) {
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
	limit := 40 * time.Second
	if os.Getenv("ACL_TEST_ENDPOINT") == "live-acl" {
		limit = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	t.Cleanup(cancel)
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
	if endpoint := os.Getenv("ACL_TEST_ENDPOINT"); endpoint != "" {
		if endpoint == "live-acl" {
			serveLiveACL(t, run, ns)
			return
		}
		serveEndpoint(t, run, ns, endpoint)
		return
	}
	var spec kernelCase
	if err = json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		t.Fatal(err)
	}
	if spec.Mode != "" {
		testNetwork(t, ctx, run, spec.Mode)
		t.Log("Completed isolated network checks", spec.Mode)
		return
	}
	list := func() []byte { return run(nil, "nft", "-nj", "list", "table", "ip", "rattle_acl") }
	apply := func(tx []byte) int {
		run(tx, "nft", "-j", "-f", "-")
		listing := list()
		if err := CheckReadback(tx, listing); err != nil {
			t.Fatal(err)
		}
		return compareListing(t, tx, listing)
	}
	old := apply(spec.Old)
	before := list()
	if spec.Capture != "" {
		out, e := os.OpenFile(spec.Capture, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = out.Write(before)
		if out.Close() != nil || e != nil {
			t.Fatal("capture failed", e)
		}
	}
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
