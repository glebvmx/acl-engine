// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Each test client repeats one call inside Rattle. Fail on a different
// layout, invalid response, wrong action or wrong absolute winner.
const lookupProgram = `// SPDX-License-Identifier: Apache-2.0
#![total]
use rattle_net_acl::{classify, prepare, Rule, Packet, TCP};
use core::mem::size_of_val;

fn main() -> u8 {
    let rules = [
%s    ];
    let raw: &[Rule] = &rules;
    let view = prepare(raw);
    let bucket = view.index(TCP, 0xc0000210, 32);
    if !view.is_valid() || bucket.offset() != 15 { return 1; }
    if size_of_val(&rules) != 320 || size_of_val(&raw) != 16
        || size_of_val(&view) != 24 || size_of_val(&bucket) != 32 { return 2; }
    let p = Packet { src: 0xcb007101, dst: %d, protocol: TCP, sport: 4321, dport: %d };
    for _ in 0usize..%d {
        %s
    }
    0
}
`

const lookupRepetitions = 1 << 20

func TestLookupCosts(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Rattle and the proof checker")
	}
	if err := os.MkdirAll("../.work", 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile("../.work/verify.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("../.work", "lookup_")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	proof, err := os.ReadFile("../wire/proofs/Lib.antt")
	if err != nil {
		t.Fatal(err)
	}
	write("proofs/Lib.antt", string(proof))
	var rules, build strings.Builder
	for i := 1; i <= 16; i++ {
		fmt.Fprintf(&rules, "        Rule { src: 0, src_prefix: 0, dst: %d, dst_prefix: 32, protocol: TCP, sport_lo: 0, sport_hi: 65535, dport_lo: 443, dport_hi: 443, permit: %t },\n", 0xc0000200+i, i != 1)
	}
	build.WriteString("load(\"@rattle//bazel:rules.bzl\", \"rattle_binary\")\n")
	var names []string
	add := func(name string, host, port int, body string) {
		names = append(names, name)
		src := "src/" + name + ".rt"
		write(src, fmt.Sprintf(lookupProgram, rules.String(), 0xc0000200+host, port, lookupRepetitions, body))
		fmt.Fprintf(&build, "rattle_binary(name=%q, root=%q, srcs=[%q], deps=[\"//:rattle_net_acl\"])\n", name, src, src)
	}
	for _, q := range []struct {
		name              string
		host, port, index int
	}{
		{"early", 1, 443, 0}, {"middle", 8, 443, 7}, {"late", 16, 443, 15}, {"miss", 16, 444, -1},
	} {
		winner := "d.index.is_none()"
		if q.index >= 0 {
			winner = fmt.Sprintf("match d.index { Some(i) => i == %d, None => false }", q.index)
		}
		for _, path := range []struct{ name, call string }{
			{"linear", "classify(&p, raw)"}, {"prepared", "view.classify(&p)"}, {"indexed", "bucket.classify(&p)"},
		} {
			add(path.name+"_"+q.name, q.host, q.port, fmt.Sprintf("let d = %s; if size_of_val(&p) != 16 || size_of_val(&d) != 24 || !d.valid || d.permit != %t || !(%s) { return 3; }", path.call, q.index > 0, winner))
		}
	}
	add("construct_view", 16, 443, "if !prepare(raw).is_valid() { return 4; }")
	add("construct_bucket", 16, 443, "if view.index(TCP, p.dst, 32).offset() != 15 { return 5; }")
	write("BUILD.bazel", build.String())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pkg := ".work/" + filepath.Base(dir)
	if err := buildProof(ctx, "..", "//"+pkg+":all", ""); err != nil {
		t.Fatal(err)
	}
	bin := func(name string) string { return filepath.Join("../bazel-bin", pkg, name) }
	read := func(path string) []byte {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, name := range names {
		f := bin(name)
		// The pinned Bazel rule emits this file only for conditional verdicts.
		if _, err := os.Lstat(f + ".verdict.axioms"); !os.IsNotExist(err) {
			t.Fatal("conditional verdict", name, err)
		}
		if len(read(f+".theorem")) == 0 || !bytes.Equal(read(f), read(f+".verdict")) {
			t.Fatal("unchecked benchmark", name)
		}
	}
	t.Logf("rules SHA-256 %s, bytes: packet 16, decision 24, rules 320, raw 16, prepared 24, indexed 32", digest([]byte(rules.String())))
	samples := map[string][]time.Duration{}
	// Rotate the first case. Discard a full warm-up round.
	for round := 0; round <= 7; round++ {
		for i := range names {
			name := names[(i+round)%len(names)]
			cmd := exec.CommandContext(ctx, bin(name))
			start := time.Now()
			if err := cmd.Run(); err != nil {
				t.Fatal(name, err)
			}
			if round > 0 {
				samples[name] = append(samples[name], time.Since(start))
			}
		}
	}
	for _, name := range names {
		times := samples[name]
		slices.Sort(times)
		t.Logf("lookup %s %.2f ns/op %v", name, float64(times[len(times)/2])/lookupRepetitions, times)
	}
}
