// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// All six views need a checked refutation. Only the rows marked live have
// a packet and counter observation in probeTracking.
var trackingMatrix = []struct {
	view, changed string
	live          bool
}{
	{"new", "invalid", true},
	{"established_original", "established_reply", true},
	{"established_reply", "established_original", true},
	{"related_original", "related_reply", false},
	{"related_reply", "related_original", true},
	{"invalid", "new", false},
}

func TestTrackingRefutations(t *testing.T) {
	if len(trackingMatrix) != 6 || len(trackingViews) != 6 {
		t.Fatal("incomplete tracking matrix")
	}
	for i, tc := range trackingMatrix {
		if tc.view != trackingViews[i] {
			t.Fatal("wrong tracking view", i, tc.view, trackingViews[i])
		}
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
				d = forwardingBoundary(t)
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
					if result, err := p.check(context.Background(), "..", d); err != nil || result["status"] != "PASS" {
						t.Fatal("maximum-size proof", n, err)
					}
				}
			}
		})
	}
}

// Require both established directions on every translated port, including
// the last one. Otherwise the entire forwarding fixture could pass by denial.
func forwardingBoundary(t *testing.T) documents {
	t.Helper()
	d := forwardDocs(t, "approved")
	op := document(d["operator"]).(object)
	for _, key := range []string{"current", "candidate", "management"} {
		doc := op["management"].(object)
		if key != "management" {
			doc = document(d[key]).(object)
		}
		array(doc["established_original"])[0].(object)["dport"] = []int{43000, 43031}
		array(doc["established_reply"])[0].(object)["sport"] = []int{43000, 43031}
		if key != "management" {
			d[key] = encodeTest(t, doc)
		}
	}
	d["operator"] = encodeTest(t, op)
	return d
}

func TestMappingFlowLimits(t *testing.T) {
	for _, mode := range []string{"translation", "forwarding"} {
		t.Run(mode, func(t *testing.T) {
			d, limit := natDocs(t, "approved"), 128
			if mode == "forwarding" {
				d, limit = forwardingBoundary(t), 32
			}
			bindings := document(d["bindings"]).(object)
			template := encodeTest(t, array(bindings["flows"])[0])
			rows := make([]object, 4)
			for i := range rows {
				row := document(template).(object)
				row["dport"] = 42001 + i
				targets := make([]object, limit/len(rows))
				for j := range targets {
					targets[j] = object{"address": wanIP, "port": 43000 + i*len(targets) + j}
				}
				if mode == "translation" && i == len(rows)-1 {
					// Only the final translation falls inside the forbidden set.
					targets[len(targets)-1]["port"] = 42001
				}
				row["targets"] = targets
				rows[i] = row
			}
			bindings["flows"] = rows
			pin := func() {
				if mode == "forwarding" {
					pinForwarding(t, d, bindings, document(d["routes"]).(object))
				} else {
					d["bindings"] = encodeTest(t, bindings)
				}
			}
			pin()
			ok := modelCase(t, mode, d, "PASS").report
			if mode == "translation" {
				if ok["choice_count"] != limit {
					t.Fatal("truncated translations", ok)
				}
				d["candidate"] = natDocs(t, "rejected")["candidate"]
			} else {
				if len(ok["paths"].([]object)) != limit {
					t.Fatal("truncated paths", ok)
				}
				candidate := document(d["candidate"]).(object)
				array(candidate["established_reply"])[0].(object)["sport"] = []int{43000, 43030}
				d["candidate"] = encodeTest(t, candidate)
			}
			bad := modelCase(t, mode, d, "FAIL").report
			if bad["choice"] != limit-1 {
				t.Fatal("wrong choice", bad)
			}
			violations := bad["violations"].(object)
			if mode == "translation" {
				w := violations["isolation_violation"].(object)
				if bad["reply"] != false || bad["original"].(object)["dport"] != uint64(42004) ||
					w["iif"] != "name:lan0" || w["oif"] != "name:wan0" || w["src"] != lanIP || w["dst"] != wanIP ||
					w["sport"] != uint64(42000) || w["dport"] != uint64(42001) {
					t.Fatal("last translation", bad)
				}
			} else {
				w := violations["missing_management"].(object)
				if bad["view"] != "established_reply" || bad["paths"].([]object)[limit-1]["original"].(object)["dport"] != uint64(42004) ||
					w["iif"] != "name:wan0" || w["oif"] != "name:lan0" || w["src"] != wanIP || w["dst"] != lanIP ||
					w["sport"] != uint64(43031) || w["dport"] != uint64(42000) {
					t.Fatal("last forwarding path", bad)
				}
			}
			last := rows[len(rows)-1]
			last["targets"] = append(last["targets"].([]object), object{"address": wanIP, "port": 44000})
			pin()
			rejectModel(t, mode, d, DefaultBudget)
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
