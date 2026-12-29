// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const httpsPermit = `{"action":"permit","protocol":"tcp","src":"198.51.100.0/24","dst":"192.0.2.10/32","sport":[0,65535],"dport":[443,443]}`

func removalInput(t *testing.T, rows ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, []byte("["+strings.Join(rows, ",")+"]"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRemovalInputs(t *testing.T) {
	ctx := context.Background()
	path := removalInput(t, ping, ping, ping)
	for _, set := range [][]int{nil, {}, {-1}, {3}, {1, 1}, {2, 0, 2}, {0, 1, 2, 3}} {
		if r, err := CheckRemoval(ctx, "..", path, set, DefaultBudget); err == nil || !reflect.DeepEqual(r, Removal{}) {
			t.Fatal("invalid positions", set, r, err)
		}
	}
	for _, row := range []string{"null", strings.Replace(ping, "icmp", "sctp", 1), strings.Replace(ping, "{", `{"action":"deny",`, 1)} {
		if r, err := CheckRemoval(ctx, "..", removalInput(t, row, ping), []int{0}, DefaultBudget); err == nil || !reflect.DeepEqual(r, Removal{}) {
			t.Fatal("invalid removed row", row, r, err)
		}
	}
	for _, n := range []int{0, 1, 5, MaxBudget + 1} {
		if r, err := CheckRemoval(ctx, "..", path, []int{1}, n); err == nil || !reflect.DeepEqual(r, Removal{}) {
			t.Fatal("work limit", n, r, err)
		}
	}
	expired, cancel := context.WithCancel(ctx)
	cancel()
	if r, err := CheckRemoval(expired, "..", path, []int{0}, DefaultBudget); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(r, Removal{}) {
		t.Fatal("cancellation", r, err)
	}
	data := []byte("[" + strings.Repeat(ping+",", MaxRules-2) + entire + "," + top + "]")
	positions := []int{MaxRules - 1, 0}
	selection, err := selectSurvivors(data, positions)
	if err != nil || !slices.Equal(positions, []int{MaxRules - 1, 0}) || !slices.Equal(selection.Removed, []int{0, MaxRules - 1}) ||
		len(selection.OldToNew) != MaxRules || selection.OldToNew[0] != nil || selection.OldToNew[MaxRules-1] != nil ||
		string(selection.Final) != "["+strings.Repeat(ping+",", MaxRules-3)+entire+"]" {
		t.Fatal("original coordinate system", err)
	}
	for i, j := range selection.OldToNew[1 : MaxRules-1] {
		if j == nil || *j != i {
			t.Fatal(i, j)
		}
	}
}

func TestBatchRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local checker")
	}
	ctx := context.Background()
	deny := strings.Replace(httpsPermit, "permit", "deny", 1)
	path := removalInput(t, deny, deny, httpsPermit)
	checked := func(original string, positions ...int) Removal {
		t.Helper()
		r, err := CheckRemoval(ctx, "..", original, positions, DefaultBudget)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(original)
		if err != nil || r.Current != digest(raw) || r.Candidate != digest(r.Final) {
			t.Fatal("input mismatch", err)
		}
		return r
	}
	zero := checked(path, 0)
	one := checked(path, 1)
	for _, r := range []Removal{zero, one} {
		final, err := r.Recommend(ctx, path, r.Removed)
		if err != nil || r.Status != "EQUIVALENT" || len(r.Changes) != 0 || string(final) != "["+deny+","+httpsPermit+"]" || !bytes.Equal(r.Final, final) {
			t.Fatal(r, err)
		}
		final[0] = 'x'
		if r.Final[0] != '[' {
			t.Fatal("alias of checked result")
		}
	}
	if string(encodeTest(t, zero.OldToNew)) != "[null,0,1]" || string(encodeTest(t, one.OldToNew)) != "[0,null,1]" ||
		zero.Binding == one.Binding || zero.Candidate != one.Candidate {
		t.Fatal("positions lost when removed rules are identical")
	}
	reject := func(r Removal, path string, set ...int) {
		t.Helper()
		if final, err := r.Recommend(ctx, path, set); err == nil || final != nil {
			t.Fatal("unexpected recommendation", r, err)
		}
	}
	added := checked(path, 1, 0)
	if !slices.Equal(added.Removed, []int{0, 1}) || string(encodeTest(t, added.OldToNew)) != "[null,null,0]" {
		t.Fatal(added)
	}
	reject(added, path, 0, 1)
	permits := removalInput(t, httpsPermit, httpsPermit)
	lost := checked(permits, 0, 1)
	reject(lost, permits, 0, 1)
	if string(lost.Final) != "[]" || string(encodeTest(t, lost.OldToNew)) != "[null,null]" {
		t.Fatal(lost)
	}
	index := 0
	want := Witness{Protocol: "tcp", Src: "198.51.100.0", Dst: "192.0.2.10", Dport: 443, Previous: Decision{"deny", &index}, Candidate: Decision{"permit", &index}}
	if added.Status != "DIFFERENT" || !reflect.DeepEqual(added.Changes, map[string]Witness{"added": want}) {
		t.Fatal(added)
	}
	want.Previous, want.Candidate = want.Candidate, Decision{Action: "deny"}
	if lost.Status != "DIFFERENT" || !reflect.DeepEqual(lost.Changes, map[string]Witness{"removed": want}) {
		t.Fatal(lost)
	}

	// The caller cannot exchange positions that happen to yield equal ACLs.
	reject(zero, path, 1)
	for _, change := range []func(*Removal){
		func(r *Removal) { r.Removed = []int{1} },
		func(r *Removal) { r.OldToNew = one.OldToNew },
		func(r *Removal) { r.Final = append(bytes.Clone(r.Final), ' ') },
		func(r *Removal) { r.Binding = one.Binding },
		func(r *Removal) { r.Certificate = lost.Certificate },
		func(r *Removal) { r.Schema = equivalenceSchema },
		func(r *Removal) { r.Coverage = "" },
		func(r *Removal) { r.Model = r.Sets },
		func(r *Removal) { r.Sets = r.Model },
		func(r *Removal) { r.RemovalModel = r.Coverage },
	} {
		copy := zero
		change(&copy)
		reject(copy, path, copy.Removed...)
	}
	var decoded Removal
	if err := json.Unmarshal(encodeTest(t, zero), &decoded); err != nil {
		t.Fatal(err)
	}
	reject(decoded, path, 0)
	if b, err := zero.Recommend(ctx, path, []int{0}); err != nil || !bytes.Equal(b, zero.Final) {
		t.Fatal(err)
	}
	// Corrupt only a test copy of the proof evidence.
	copy := zero
	copy.root = t.TempDir()
	store := filepath.Join(copy.root, ".work")
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{zero.Binding, zero.Certificate} {
		data, err := os.ReadFile(filepath.Join(zero.root, ".work", id+".antt"))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(store, id+".antt"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	models := filepath.Join(copy.root, "checks", "proofs")
	if err := os.MkdirAll(models, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Coverage.antt", "Input.antt", "PacketSets.antt", "Removal.antt"} {
		data, err := os.ReadFile(filepath.Join(zero.root, "checks", "proofs", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(models, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := copy.Recommend(ctx, path, []int{0}); err != nil {
		t.Fatal(err)
	}
	t.Run("model-drift", func(t *testing.T) {
		for _, name := range []string{"Coverage", "Input", "PacketSets", "Removal"} {
			model := filepath.Join(models, name+".antt")
			raw, err := os.ReadFile(model)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(model, append(raw, ' '), 0600); err != nil {
				t.Fatal(err)
			}
			if b, err := copy.Recommend(ctx, path, []int{0}); b != nil || err == nil || err.Error() != "proof model changed: "+name {
				t.Fatal("stale recommendation", name, err)
			}
			if err := os.WriteFile(model, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	})
	if _, err := copy.Recommend(ctx, path, []int{0}); err != nil {
		t.Fatal("restored model files", err)
	}
	if err := os.WriteFile(filepath.Join(store, zero.Binding+".antt"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(copy, path, 0)
	if err := os.WriteFile(path, []byte("[ "+deny+","+deny+","+httpsPermit+"]"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(zero, path, 0)
}

func TestRemovalBinding(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local checker")
	}
	ctx := context.Background()
	s := sample("["+httpsPermit+","+httpsPermit+"]", "["+httpsPermit+"]", "")
	r, err := selectSurvivors(s.current, []int{0})
	if err != nil {
		t.Fatal(err)
	}
	all, err := parsePolicies(s, true)
	if err != nil {
		t.Fatal(err)
	}
	hits, trees, err := propose(ctx, all, DefaultBudget, true)
	if err != nil || len(hits) != 0 {
		t.Fatal(hits, err)
	}
	link, err := bindingTerm(s, hits, true)
	if err != nil {
		t.Fatal(err)
	}
	p := proposal{claim: string(certificateTerm(all, hits, trees)), binding: string(attachRemoval(link, r)), deps: []string{"Input", "PacketSets", "Removal"}}
	if _, err = checkModel(ctx, "..", []byte(p.claim), []byte(p.binding), p.deps...); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Removal){
		func(r *Removal) { r.Removed = []int{1} },
		func(r *Removal) { r.Removed = []int{0, 0} },
		func(r *Removal) { r.OldToNew = []*int{r.OldToNew[1], nil} },
	} {
		bad := r
		change(&bad)
		rejectProof(t, p, p.claim, string(attachRemoval(link, bad)))
	}
	// This candidate still normalizes to the same /24. Access equality alone
	// would accept it, but it is not the submitted surviving row.
	s.candidate = bytes.Replace(s.candidate, []byte("198.51.100.0/24"), []byte("198.51.100.1/24"), 1)
	alternate, err := bindingTerm(s, hits, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = checkTerms(ctx, "..", []byte(p.claim), alternate); err != nil {
		t.Fatal("expected equivalent normalization", err)
	}
	rejectProof(t, p, p.claim, string(attachRemoval(alternate, r)))
}
