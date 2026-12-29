// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The live fixture in probeTracking observes new, both established
// directions and related_reply. related_original and invalid are model-only.
func TestTrackingRefutations(t *testing.T) {
	for _, tc := range []struct{ view, changed string }{
		{"new", "invalid"},
		{"established_original", "established_reply"},
		{"established_reply", "established_original"},
		{"related_original", "related_reply"},
		{"related_reply", "related_original"},
		{"invalid", "new"},
	} {
		t.Run(tc.view, func(t *testing.T) {
			d := docsFor(t, "tracking", "tracking-current", "tracking-approved", "tracking-operator")
			m := document(d["candidate"]).(object)
			reason := "unauthorized"
			switch tc.view {
			case "established_original", "established_reply":
				m[tc.view] = []object{}
				reason = "missing_management"
			case "related_original", "related_reply":
				// Use the same addresses as the established flow, but
				// represent associated errors with portless ICMP.
				direction := "established_reply"
				if tc.view == "related_original" {
					direction = "established_original"
				}
				rule := array(document(d["candidate"]).(object)[direction])[0].(object)
				rule["protocol"] = "icmp"
				delete(rule, "sport")
				delete(rule, "dport")
				m[tc.view] = []object{rule}
			default:
				m[tc.view] = m["established_reply"]
			}
			d["candidate"] = encodeTest(t, m)
			p := modelCase(t, "tracking", d, "FAIL")
			if p.report["view"] != tc.view || p.report["violations"].(object)[reason] == nil {
				t.Fatal(p.report)
			}
			if testing.Short() {
				return
			}
			dir := t.TempDir()
			write := func(key string, data []byte) string {
				t.Helper()
				path := filepath.Join(dir, key)
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				return path
			}
			paths := []string{write("current", d["current"]), write("candidate", d["candidate"]), write("operator", d["operator"])}
			report := write("report", encodeTest(t, p.report))
			recheck := func() (string, error) {
				return Recheck(context.Background(), "..", "tracking", paths, report, DefaultBudget)
			}
			if status, err := recheck(); err != nil || status != "FAIL" {
				t.Fatal("original counterexample", status, err)
			}
			p.report["view"] = tc.changed
			write("report", encodeTest(t, p.report))
			if status, err := recheck(); err == nil || err.Error() != "report differs from fresh verification" || status != "" {
				t.Fatal("changed view", status, err)
			}
		})
	}
}

func TestMappingBounds(t *testing.T) {
	for _, tc := range []struct {
		mode       string
		limit      int
		diagnostic string
	}{
		{"translation", 128, "invalid target count"},
		{"forwarding", 32, "forwarding choice limit"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			var d documents
			if tc.mode == "forwarding" {
				d = forwardDocs(t, "approved")
			} else {
				d = natDocs(t, "approved")
			}
			bindings := document(d["bindings"]).(object)
			row := array(bindings["flows"])[0].(object)
			bindings["flows"] = []object{row}
			for n := tc.limit; n <= tc.limit+1; n++ {
				targets := make([]object, n)
				for i := range targets {
					targets[i] = object{"address": wanIP, "port": 43000 + i}
				}
				row["targets"] = targets
				if tc.mode == "forwarding" {
					pinForwarding(t, d, bindings, document(d["routes"]).(object))
				} else {
					d["bindings"] = encodeTest(t, bindings)
				}
				p, err := generate(context.Background(), tc.mode, d, DefaultBudget)
				if n > tc.limit {
					if err == nil || err.Error() != tc.diagnostic || p.report != nil {
						t.Fatal(n, "expected refusal at choice limit", err)
					}
					continue
				}
				if err != nil || p.report["status"] != "PASS" {
					t.Fatal(n, "valid maximum-size input", err)
				}
				count := p.report["choice_count"]
				if tc.mode == "forwarding" {
					count = len(p.report["paths"].([]object))
				}
				if count != n {
					t.Fatal("truncated choices", count, n)
				}
				if !testing.Short() {
					checkMappingTimeout(t, p, d)
				}
			}
		})
	}
}

// Stall the build worker only after it has received both maximum-size
// proof inputs. A deadline that expires during setup must fail this test.
func checkMappingTimeout(t *testing.T, p proposal, d documents) {
	t.Helper()
	root := t.TempDir()
	checks, err := filepath.Abs("../checks")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(checks, filepath.Join(root, "checks")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "scripts"), 0700); err != nil {
		t.Fatal(err)
	}
	const worker = `build() {
    cp .work/proof_*/proofs/{Certificate,Binding}.antt .
    sleep 30
    touch completed
}
`
	if err := os.WriteFile(filepath.Join(root, "scripts", "toolchain.sh"), []byte(worker), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if result, err := p.check(ctx, root, d); err != context.DeadlineExceeded || result != nil {
		t.Fatal("expected UNKNOWN on proof timeout", err)
	}
	for name, want := range map[string]string{"Certificate.antt": p.claim, "Binding.antt": p.binding} {
		got, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || string(got) != want {
			t.Fatal("proof worker did not receive", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "completed")); !os.IsNotExist(err) {
		t.Fatal("build ran to completion despite timeout", err)
	}
	files, err := os.ReadDir(filepath.Join(root, ".work"))
	if err != nil || len(files) != 1 || files[0].Name() != "verify.lock" {
		t.Fatal("timeout left proof evidence or a temporary package", files, err)
	}
}

func TestReverseTupleCollision(t *testing.T) {
	d := natDocs(t, "approved")
	bindings := document(d["bindings"]).(object)
	first := array(bindings["flows"])[0].(object)
	first["targets"] = []object{{"address": wanIP, "port": 42000}}
	second := object{
		"iif": "wan0", "oif": "lan0", "kind": "dnat", "protocol": "udp",
		"src": wanIP, "dst": lanIP, "dport": 42000,
		"targets": []object{{"address": "192.0.2.3", "port": 43001}},
	}
	for i, order := range [][]object{{first, second}, {second, first}} {
		bindings["flows"] = order
		second["sport"] = 42001
		d["bindings"] = encodeTest(t, bindings)
		if p, err := generate(context.Background(), "translation", d, DefaultBudget); err != nil || p.report["choice_count"] != 2 {
			t.Fatal(i, "distinct tuples", err)
		}
		// Only the source port changes. The second original tuple now
		// equals the reverse of the translated first packet.
		second["sport"] = 42000
		d["bindings"] = encodeTest(t, bindings)
		p, err := generate(context.Background(), "translation", d, DefaultBudget)
		if err == nil || err.Error() != "reverse tuple collision" || p.report != nil {
			t.Fatal(i, "expected reverse tuple collision", err)
		}
	}
}
