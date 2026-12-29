// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func encodeTest(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func docsFor(t *testing.T, mode string, files ...string) documents {
	t.Helper()
	paths := []string{}
	for _, s := range files {
		paths = append(paths, "../examples/"+s+".json")
	}
	docs, err := readDocuments(context.Background(), mode, paths)
	if err != nil {
		t.Fatal(err)
	}
	return docs
}
func modelCase(t *testing.T, mode string, d documents, status string) proposal {
	t.Helper()
	p, e := generate(context.Background(), mode, d, DefaultBudget)
	if e != nil || p.report["status"] != status {
		t.Fatalf("%s: %v %v", mode, e, p.report)
	}
	if !testing.Short() {
		if _, err := p.check(context.Background(), "..", d); err != nil {
			t.Fatal(mode, status, err)
		}
	}
	return p
}
func rejectModel(t *testing.T, mode string, d documents, budget int) {
	t.Helper()
	if _, err := generate(context.Background(), mode, d, budget); err == nil {
		t.Fatalf("%s accepted malformed input", mode)
	}
}
func rejectProof(t *testing.T, p proposal, claim, link string, diagnostics ...string) {
	t.Helper()
	if testing.Short() {
		return
	}
	if claim == p.claim && link == p.binding {
		t.Fatal("no mutation")
	}
	if _, err := checkModel(context.Background(), "..", []byte(claim), []byte(link), p.deps...); err == nil || !strings.Contains(err.Error(), "AnTT check incomplete") {
		t.Fatalf("expected theorem rejection, got %v", err)
	}
	log, err := os.ReadFile("../.work/proof-error.log")
	if err != nil || !strings.Contains(string(log), ".antt:") {
		t.Fatal("no proof diagnostics", err)
	}
	for _, want := range diagnostics {
		if !strings.Contains(string(log), want) {
			t.Fatalf("expected rejection at %q, see proof-error.log", want)
		}
	}
}
func mutate(t *testing.T, p proposal, from, to string) {
	t.Helper()
	rejectProof(t, p, strings.ReplaceAll(p.claim, from, to), p.binding)
}

func TestProfileDigests(t *testing.T) {
	for _, c := range []struct{ candidate, status string }{
		{"profile-approved", "PASS"}, {"profile-rejected", "FAIL"},
	} {
		d := docsFor(t, "profile", "current", c.candidate, "profile-operator")
		p := modelCase(t, "profile", d, c.status)
		for _, key := range []string{"current", "candidate", "operator"} {
			t.Run(c.status+"-"+key, func(t *testing.T) {
				original := d[key]
				defer func() { d[key] = original }()
				d[key] = append(original, ' ')
				fresh := modelCase(t, "profile", d, c.status)
				if fresh.claim == p.claim || fresh.binding == p.binding {
					t.Fatal("input bytes did not change both proof documents")
				}
				rejectProof(t, p, p.claim, fresh.binding, "bound_hashes")
				rejectProof(t, fresh, fresh.claim, p.binding, "bound_hashes")
			})
		}
	}
}

func TestProfileZoneChange(t *testing.T) {
	d := docsFor(t, "profile", "current", "profile-approved", "profile-operator")
	rows := array(document(d["candidate"]))
	// Pin the IPv6 permit to the original device. Required access follows
	// the LAN zone, even when its physical interface changes.
	rows[2].(object)["iif"] = "name:lan0"
	d["candidate"] = encodeTest(t, rows)
	modelCase(t, "profile", d, "PASS")
	op := document(d["operator"]).(object)
	op["interfaces"] = object{"lan0": "WAN", "wan0": "LAN"}
	d["operator"] = encodeTest(t, op)
	p := modelCase(t, "profile", d, "FAIL")
	w := p.report["violations"].(object)["missing_management"].(object)
	if w["iif"] != "name:wan0" || w["family"] != 6 || w["direction"] != "input" || w["dport"] != uint64(42000) {
		t.Fatal(w)
	}
}

func TestProfileCoverage(t *testing.T) {
	d := docsFor(t, "profile", "current", "profile-approved", "profile-operator")
	p := modelCase(t, "profile", d, "PASS")
	mutate(t, p, " row_3)).1", " row_0)).1")
	mutate(t, p, ` "LAN"`, ` "INSIDE"`)
	rejectProof(t, p, regexp.MustCompile(`udp = \(cut .*? \}\)`).ReplaceAllString(p.claim, "udp = leaf })"), p.binding)
	rejectModel(t, "profile", d, 1)
	d = docsFor(t, "profile", "current", "profile-rejected", "profile-operator")
	p = modelCase(t, "profile", d, "FAIL")
	w := p.report["violations"].(object)["isolation_violation"].(object)
	if w["iif"] != "name:wan0" || w["family"] != 6 || w["src"] != "::1" || w["sport"] != uint64(43000) || w["dport"] != uint64(42000) || *w["candidate"].(Decision).Index != 1 {
		t.Fatal(w)
	}
	mutate(t, p, "context = pair 3 0", "context = pair 2 0")
	p.report["input_sha256"] = d.hashes()
	d["report"] = encodeTest(t, p.report)
	again, err := generate(context.Background(), "replay", d, DefaultBudget)
	if err != nil || again.claim != p.claim || again.binding != p.binding {
		t.Fatal("replay", err)
	}
	for k, v := range (object{"direction": "output", "iif": "name:lan0", "sport": 43001, "candidate": object{"action": "permit", "index": true}}) {
		prev := w[k]
		w[k] = v
		d["report"] = encodeTest(t, p.report)
		rejectModel(t, "replay", d, DefaultBudget)
		w[k] = prev
	}
	d["report"] = encodeTest(t, p.report)
	d["current"] = []byte("[] ")
	rejectModel(t, "replay", d, DefaultBudget)
}
func TestProfileBoundary(t *testing.T) {
	row := fixtureRule("tcp", "::/0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 65535)
	row["sport"] = []int{0, 0}
	row["direction"] = "forward"
	row["iif"] = "!zone:WAN"
	row["oif"] = "name:wan0"
	d := documents{"current": []byte("[]"), "candidate": encodeTest(t, []object{row})}
	row["iif"] = "zone:LAN"
	op := object{"interfaces": object{"lan0": "LAN", "wan0": "WAN"}, "management": []any{}, "exceptions": []object{row}, "forbidden": []any{}}
	d["operator"] = encodeTest(t, op)
	p := modelCase(t, "profile", d, "FAIL")
	w := p.report["violations"].(object)["unauthorized"].(object)
	if w["iif"] != "other" || w["dst"] != "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" || w["dport"] != uint64(65535) {
		t.Fatal(w)
	}
	for k, v := range (object{"src": "0.0.0.0/0", "direction": "output", "iif": "!absent", "protocol": "icmpv6", "stage": false, "sport": []int{1, 0}}) {
		old := row[k]
		row[k] = v
		d["candidate"] = encodeTest(t, []object{row})
		rejectModel(t, "profile", d, DefaultBudget)
		if old == nil {
			delete(row, k)
		} else {
			row[k] = old
		}
	}
	d["candidate"] = []byte("[" + strings.Replace(ping, "permit", "deny", 1) + "," + ping + "]")
	modelCase(t, "profile", d, "PASS")
	op["interfaces"] = object{"bad name": "zone"}
	d["operator"] = encodeTest(t, op)
	rejectModel(t, "profile", d, DefaultBudget)
}
func TestTrackingViews(t *testing.T) {
	d := docsFor(t, "tracking", "tracking-current", "tracking-approved", "tracking-operator")
	p := modelCase(t, "tracking", d, "PASS")
	mutate(t, p, " snapshot_established_reply_safe ", " snapshot_new_safe ")
	rejectModel(t, "tracking", d, 6)
	base := d["candidate"]
	for _, k := range []string{"new", "related_original", "related_reply", "invalid"} {
		m := document(base).(object)
		m[k] = m["established_reply"]
		d["candidate"] = encodeTest(t, m)
		test, e := generate(context.Background(), "tracking", d, 100000)
		if e != nil || test.report["view"] != k || test.report["violations"].(object)["unauthorized"] == nil {
			t.Fatal(k, e)
		}
	}
	d = docsFor(t, "tracking", "tracking-current", "tracking-rejected", "tracking-operator")
	p = modelCase(t, "tracking", d, "FAIL")
	if p.report["view"] != "established_reply" || p.report["violations"].(object)["missing_management"] == nil {
		t.Fatal(p.report)
	}
	m := document(d["candidate"]).(object)
	m["invalid"] = m["established_original"]
	d["candidate"] = encodeTest(t, m)
	q, e := generate(context.Background(), "tracking", d, DefaultBudget)
	if e != nil {
		t.Fatal(e)
	}
	rejectProof(t, p, p.claim, q.binding)
	op := d["operator"]
	for _, k := range []string{"helpers", "existing", "expiry", "untracked", "offload"} {
		o := document(op).(object)
		o["assumptions"].(object)[k] = "unsupported"
		d["operator"] = encodeTest(t, o)
		rejectModel(t, "tracking", d, DefaultBudget)
	}
	d["operator"] = op
	for _, k := range []string{"current", "candidate", "operator"} {
		old := d[k]
		o := document(old).(object)
		delete(o, "assumptions")
		delete(o, "invalid")
		d[k] = encodeTest(t, o)
		rejectModel(t, "tracking", d, DefaultBudget)
		d[k] = old
	}
}

func TestFixedModelLimits(t *testing.T) {
	for _, mode := range []string{"execution", "routing", "translation"} {
		if _, e := generate(context.Background(), mode, nil, 1); e == nil || !strings.Contains(e.Error(), "fixed structural limits") {
			t.Fatal(mode, e)
		}
	}
}
