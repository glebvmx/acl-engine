// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
)

func certificateCase(t *testing.T, s snapshot) (proposal, map[string]Witness) {
	t.Helper()
	g, e := parsePolicies(s, false)
	if e != nil {
		t.Fatal(e)
	}
	hits, trees, e := propose(context.Background(), g, DefaultBudget, false)
	if e != nil {
		t.Fatal(e)
	}
	link, e := bindingTerm(s, hits, false)
	if e != nil {
		t.Fatal(e)
	}
	return proposal{claim: string(certificateTerm(g, hits, trees)), binding: string(link), deps: []string{"Input", "PacketSets"}}, hits
}
func checkedCase(t *testing.T, s snapshot) (proposal, map[string]Witness) {
	t.Helper()
	p, h := certificateCase(t, s)
	if !testing.Short() {
		if _, e := checkTerms(context.Background(), "..", []byte(p.claim), []byte(p.binding)); e != nil {
			t.Fatal(e)
		}
	}
	return p, h
}
func TestProofExamples(t *testing.T) {
	for _, name := range []string{"approved", "candidate"} {
		f := exampleFiles(t)
		f.Candidate = "../examples/" + name + ".json"
		s, e := fingerprint(context.Background(), f)
		if e != nil {
			t.Fatal(e)
		}
		p, hits := certificateCase(t, s)
		files := map[string]string{"Certificate": p.claim, "Binding": p.binding}
		if name == "candidate" {
			files = map[string]string{"Counterexample": p.claim, "CounterexampleBinding": strings.Replace(p.binding, "proofs.Certificate use", "proofs.Counterexample use", 1)}
		}
		for module, src := range files {
			data, e := os.ReadFile("../checks/proofs/" + module + ".antt")
			if e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(data, []byte(src)) {
				t.Errorf("%s differs, stored %d generated %d", module, len(data), len(src))
			}
		}
		if name == "approved" {
			rejectProof(t, p, regexp.MustCompile("(?m)^tcp = .*").ReplaceAllString(p.claim, "tcp = leaf"), p.binding)
		} else {
			mutate(t, p, "index = some 0", "index = some 1")
			orig := hits["unauthorized"]
			for _, field := range []string{"packet", "previous", "candidate"} {
				w := orig
				switch field {
				case "packet":
					w.Dport++
				case "previous":
					w.Previous.Action = "permit"
				case "candidate":
					i := 47
					w.Candidate.Index = &i
				}
				hits["unauthorized"] = w
				link, e := bindingTerm(s, hits, false)
				if e != nil {
					t.Fatal(e)
				}
				rejectProof(t, p, p.claim, string(link))
			}
		}
	}
}

func TestCertificateBinding(t *testing.T) {
	s := sample("[]", "["+entire+"]", strings.Replace(emptyGuard, "[]", "["+entire+"]", 1))
	p, hits := checkedCase(t, s)
	if len(hits) != 0 {
		t.Fatal(hits)
	}
	s.operator = []byte(emptyGuard)
	link, e := bindingTerm(s, hits, false)
	if e != nil {
		t.Fatal(e)
	}
	forged := regexp.MustCompile("(?s)  exceptions = .*?;\n  management").ReplaceAllString(p.claim, "  exceptions = [];\n  management")
	rejectProof(t, p, forged, string(link))
	equiv, e := bindingTerm(s, hits, true)
	if e != nil {
		t.Fatal(e)
	}
	rejectProof(t, p, p.claim, string(equiv))
	deny := strings.Replace(entire, "permit", "deny", 1)
	s = sample("[]", "["+deny+"]", emptyGuard)
	p, hits = checkedCase(t, s)
	s.candidate = bytes.Replace(s.candidate, []byte("deny"), []byte("reject"), 1)
	if link, e = bindingTerm(s, hits, false); e == nil {
		rejectProof(t, p, p.claim, string(link))
	}
}
func TestCertificateBoundaries(t *testing.T) {
	const all = "0.0.0.0/0"
	ssh := fixtureRule("tcp", all, "192.0.2.2/32", 22)
	dns := fixtureRule("udp", all, "192.0.2.53/32", 53)
	block := fixtureRule("tcp", "10.0.0.0/8", "192.0.2.2/32", 22)
	block["action"] = "deny"
	icmp := document([]byte(ping))
	makeInput := func(a, b, exceptions, management, forbidden []any) snapshot {
		return snapshot{current: encodeTest(t, a), candidate: encodeTest(t, b), operator: encodeTest(t, object{"exceptions": exceptions, "management": management, "forbidden": forbidden})}
	}
	empty := []any{}
	s := makeInput([]any{ssh, dns, icmp}, []any{block, ssh, dns, icmp}, empty, []any{dns, icmp}, []any{fixtureRule("tcp", "10.0.0.0/8", "192.0.2.2/32", 22)})
	if _, h := checkedCase(t, s); len(h) != 0 {
		t.Fatal(h)
	}
	s = makeInput([]any{icmp}, []any{dns, ssh}, empty, []any{icmp}, []any{ssh})
	if _, h := checkedCase(t, s); len(h) != 3 {
		t.Fatal(h)
	}
	s = makeInput(empty, []any{fixtureRule("tcp", all, "192.0.2.2/31", 22)}, []any{ssh}, empty, empty)
	if _, h := checkedCase(t, s); h["unauthorized"].Dst != "192.0.2.3" {
		t.Fatal(h)
	}
	deny := document([]byte(strings.Replace(entire, "permit", "deny", 1)))
	if p, h := checkedCase(t, makeInput(empty, []any{deny, ssh}, empty, empty, empty)); len(h) != 0 || !strings.Contains(p.claim, "tcp = leaf") {
		t.Fatal(h)
	}
	if _, h := checkedCase(t, makeInput(empty, []any{ssh, deny}, empty, empty, empty)); h["unauthorized"].Candidate.Index == nil || *h["unauthorized"].Candidate.Index != 0 {
		t.Fatal(h)
	}
	rows := []any{}
	for n := 0; n <= 32; n++ {
		rows = append(rows, fixtureRule("tcp", format("203.0.113.253/%d", n), format("192.0.2.193/%d", 32-n), 22))
	}
	if _, h := checkedCase(t, makeInput(empty, rows, empty, empty, empty)); len(h) != 1 {
		t.Fatal(h)
	}
	s = sample("["+strings.Replace(ping, all, "192.0.2.255/24", 1)+"]", "["+strings.Replace(ping, "icmp", "\\u0069cmp", 1)+"]", emptyGuard)
	if _, h := checkedCase(t, s); len(h) != 1 {
		t.Fatal(h)
	}
}

func TestFullSizeEquivalence(t *testing.T) {
	if testing.Short() {
		t.Skip("requires local checker")
	}
	ctx := context.Background()
	for _, size := range []int{705, MaxRules} {
		f := edgeFiles(t, size)
		same, e := CheckEquivalent(ctx, "..", f.Current, f.Current, 5000000)
		if e != nil || same.Status != "EQUIVALENT" {
			t.Fatal(size, e, same.Status)
		}
		diff, e := CheckEquivalent(ctx, "..", f.Current, f.Candidate, 5000000)
		if e != nil || diff.Status != "DIFFERENT" || len(diff.Changes) == 0 {
			t.Fatal(size, e, diff.Status)
		}
		if _, e = CheckEquivalent(ctx, "..", f.Current, f.Current, 100); e == nil {
			t.Fatal("limit")
		}
	}
}
func TestEdgeRefutation(t *testing.T) {
	f := edgeFiles(t, 128)
	s, e := fingerprint(context.Background(), f)
	if e != nil {
		t.Fatal(e)
	}
	p, h := certificateCase(t, s)
	s.candidate = encodeTest(t, edgeSet(128, false)["rejected"])
	bad, e := bindingTerm(s, h, false)
	if e != nil {
		t.Fatal(e)
	}
	rejectProof(t, p, p.claim, string(bad))
	rules, e := parsePolicies(s, false)
	if e != nil {
		t.Fatal(e)
	}
	hits, _, e := propose(context.Background(), rules, 10000, false)
	w := hits["isolation_violation"]
	if e != nil || len(hits) != 1 || w.Src != "192.168.50.17" || w.Dst != "10.0.0.5" || w.Protocol != "tcp" || w.Dport != 22 || w.Previous.Index != nil || w.Candidate.Action != "permit" || w.Candidate.Index == nil || *w.Candidate.Index != 46 {
		t.Fatal(w, e)
	}
	checkedCase(t, s)
}
