// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

const emptyGuard = `{"exceptions":[],"management":[],"forbidden":[]}`
const ping = `{"action":"permit","protocol":"icmp","src":"0.0.0.0/0","dst":"0.0.0.0/0"}`
const entire = `{"action":"permit","protocol":"tcp","src":"0.0.0.0/0","dst":"0.0.0.0/0","sport":[0,65535],"dport":[0,65535]}`
const top = `{"action":"deny","protocol":"tcp","src":"255.255.255.255/32","dst":"255.255.255.255/32","sport":[65535,65535],"dport":[65535,65535]}`

func sample(a, b, g string) snapshot {
	return snapshot{current: []byte(a), candidate: []byte(b), operator: []byte(g)}
}
func TestRejectBadInput(t *testing.T) {
	for _, bad := range []string{
		"null", "[] []", "{}", "[null]", `[{"protocol":"icmp","protocol":"udp"}]`,
		"[" + strings.Repeat(entire+",", MaxRules) + entire + "]",
		strings.Repeat(" ", 1<<20) + "[]",
	} {
		if _, err := parsePolicies(sample("[]", bad, emptyGuard), false); err == nil {
			t.Fatal("accepted malformed document")
		}
	}
	for _, bad := range []string{
		strings.Replace(entire, "tcp", "gre", 1),
		strings.Replace(entire, "src", "Src", 1),
		strings.Replace(entire, "0.0.0.0/0", "::/0", 1),
		strings.Replace(entire, "0.0.0.0/0", "0.0.0.0/33", 1),
		strings.Replace(entire, "0.0.0.0/0", "0.0.0.0/+1", 1),
		strings.Replace(entire, "0,65535", "2,1", 1),
		strings.Replace(entire, "0,65535", "null,123", 1),
		strings.Replace(entire, "65535", "65536", 1),
		strings.Replace(entire, "65535", "false", 1),
		strings.Replace(entire, "65535", "1.0", 1),
		strings.Replace(entire, "tcp", "icmp", 1),
		strings.Replace(entire, "{", `{"\u0073rc":"0.0.0.0/0",`, 1),
		strings.Replace(ping, "{", `{"sport":null,`, 1),
	} {
		if _, err := parsePolicies(sample("[]", "["+entire+","+bad+"]", emptyGuard), false); err == nil {
			t.Fatal("accepted invalid suffix", bad)
		}
	}
	for _, field := range []string{"fragment", "route", "nat", "conntrack"} {
		bad := "[" + strings.Replace(ping, "{", fmt.Sprintf(`{"%s":false,`, field), 1) + "]"
		if _, err := parsePolicies(sample(bad, "[]", emptyGuard), false); err == nil {
			t.Fatal(field)
		}
	}
	for _, g := range []string{`{}`, `{"management":[],"exceptions":[],"forbidden":null}`, strings.Replace(emptyGuard, "{", `{"exceptions":[],`, 1)} {
		if _, err := parsePolicies(sample("[]", "[]", g), false); err == nil {
			t.Fatal(g)
		}
	}
}
func TestCountsAndShadowing(t *testing.T) {
	analyze := func(a, b, g string) Diff {
		p, err := parsePolicies(sample(a, b, g), false)
		if err != nil {
			t.Fatal(err)
		}
		d, err := compare(context.Background(), p, DefaultBudget)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	allowed := strings.Replace(top, "deny", "permit", 1)
	d := analyze("["+entire+"]", "["+top+","+entire+","+allowed+"]", emptyGuard)
	w := d.Changes["removed"]
	if d.Removed != "1" || d.Added != "0" || w.Src != "255.255.255.255" || w.Dport != 65535 || w.Candidate.Index == nil || *w.Candidate.Index != 0 || w.Candidate.Action != "deny" || !reflect.DeepEqual(d.Shadowing, []Shadow{{1, "partial"}, {2, "full"}}) {
		t.Fatal(d)
	}
	d = analyze("[]", "["+entire+","+strings.Replace(entire, "tcp", "udp", 1)+","+ping+"]", emptyGuard)
	want := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 97), new(big.Int).Lsh(big.NewInt(1), 64))
	if d.Added != want.String() || d.Removed != "0" || d.Changes["added"].Previous.Index != nil {
		t.Fatal(d)
	}
	g := fmt.Sprintf(`{"management":[%s],"forbidden":[%s],"exceptions":[%s]}`, ping, allowed, entire)
	d = analyze("[]", "["+entire+"]", g)
	if len(d.Violations) != 2 || d.Violations["missing_management"].Protocol != "icmp" || d.Violations["isolation_violation"].Dport != 65535 {
		t.Fatal(d)
	}
}
func TestBudgetsAndReplay(t *testing.T) {
	ctx := context.Background()
	d, err := compare(ctx, policies{}, 27)
	if err != nil || !d.Equivalent {
		t.Fatal(d, err)
	}
	if _, _, err = propose(ctx, policies{}, 27, false); err == nil {
		t.Fatal("diagnostic success used as proof")
	}
	if out, err := compare(ctx, policies{}, 26); err == nil || !reflect.DeepEqual(out, Diff{}) {
		t.Fatal("partial results")
	}
	// One deny at the maximum address and port in all four dimensions.
	// Four cuts separate the singleton from four misses. Track the charged
	// work independently from the number of regions retained in the tree.
	edge, err := parsePolicies(sample("[]", "["+top+"]", emptyGuard), false)
	if err != nil {
		t.Fatal(err)
	}
	full := partition{work: work{ctx, MaxBudget}, all: edge}
	tree, err := full.visit("tcp", edge, domain("tcp"))
	if err != nil || full.leaves != 5 || strings.Count(tree, "leaf") != full.leaves || strings.Count(tree, "(cut ") != 4 {
		t.Fatalf("boundary partition: %q, %d leaves, %v", tree, full.leaves, err)
	}
	used := MaxBudget - full.left
	short := partition{work: work{ctx, used - 1}, all: edge}
	if partial, err := short.visit("tcp", edge, domain("tcp")); err == nil || err.Error() != "budget exhausted" || partial != "" {
		t.Fatalf("short budget returned %q, %v", partial, err)
	}
	t.Logf("TCP singleton: %d work units, %d retained regions", used, full.leaves)
	p := policies{}
	for i := uint64(1); i < 49; i += 2 {
		for dim := 0; dim < 2; dim++ {
			b := domain("tcp")
			b[dim] = interval{i, i + 1}
			p[dim] = append(p[dim], rule{protocol: "tcp", bounds: b, index: len(p[dim])})
		}
	}
	if hits, trees, err := propose(ctx, p, MaxBudget, false); err == nil || err.Error() != "certificate leaf limit" || len(hits) != 0 || trees != [3]string{} {
		t.Fatal("leaf exhaustion must discard the entire certificate", err)
	}
	if err := (winners{}).replay(p, "tcp", point{1, 1, 0, 0}); err == nil {
		t.Fatal("incorrect winner accepted")
	}
}
func TestCheckedEquivalence(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local checker")
	}
	ctx := context.Background()
	f := exampleFiles(t)
	write := func(path, data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(f.Current, "["+entire+"]")
	left := strings.Replace(entire, "0,65535", "0,32767", 1)
	right := strings.Replace(entire, "0,65535", "32768,65535", 1)
	write(f.Candidate, "["+left+","+right+"]")
	d, err := CheckEquivalent(ctx, "..", f.Current, f.Candidate, DefaultBudget)
	if err != nil || d.Status != "EQUIVALENT" || len(d.Changes) != 0 {
		t.Fatal(d, err)
	}
	write(f.Candidate, "[]")
	d, err = CheckEquivalent(ctx, "..", f.Current, f.Candidate, DefaultBudget)
	if err != nil || d.Status != "DIFFERENT" || d.Changes["removed"].Previous.Index == nil || d.Changes["removed"].Candidate.Index != nil {
		t.Fatal(d, err)
	}
	d, err = CheckEquivalent(ctx, "..", f.Candidate, f.Current, DefaultBudget)
	if err != nil || d.Status != "DIFFERENT" || d.Changes["added"].Candidate.Index == nil {
		t.Fatal(d, err)
	}
}
func TestIndependentBinding(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local checker")
	}
	ctx := context.Background()
	f := exampleFiles(t)
	s, err := fingerprint(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePolicies(s, false)
	if err != nil {
		t.Fatal(err)
	}
	hits, trees, err := propose(ctx, p, DefaultBudget, false)
	if err != nil || len(hits) != 0 {
		t.Fatal(err)
	}
	s.candidate = bytes.ReplaceAll(s.candidate, []byte("192.0.2.10/32"), []byte("192.0.2.0/24"))
	link, err := bindingTerm(s, hits, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = checkTerms(ctx, "..", certificateTerm(p, hits, trees), link)
	if err == nil || !strings.Contains(err.Error(), "AnTT check incomplete") {
		t.Fatal("substitution passed", err)
	}
	log, err := os.ReadFile("../.work/proof-error.log")
	if err != nil || !bytes.Contains(log, []byte("Binding.antt")) {
		t.Fatal("expected rejection of binding", err)
	}
	lock, err := os.Open(filepath.Join("..", ".work", "verify.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	a, err := Verify(ctx, "..", f)
	var r *Rejection
	if !errors.As(err, &r) || r.Code != 2 || !json.Valid(r.Report) || !bytes.Contains(r.Report, []byte("busy")) {
		t.Fatal(err)
	}
	if _, err = a.Transaction(f); err == nil {
		t.Fatal("lock contention yielded approval")
	}
}
func BenchmarkCompareEdge(b *testing.B) {
	for _, n := range []int{128, 1024} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			files := edgeFiles(b, n)
			s, err := fingerprint(context.Background(), files)
			if err != nil {
				b.Fatal(err)
			}
			p, err := parsePolicies(s, false)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := compare(context.Background(), p, MaxBudget); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
