// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func verifyVolumes(t *testing.T, d documents) proposal {
	t.Helper()
	start := time.Now()
	p, err := generate(context.Background(), "profile-measure", d, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if !testing.Short() {
		if _, err := p.check(context.Background(), "..", d); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("rows=%d work=%v leaves=%v claim=%d binding=%d elapsed=%v", len(p.report["rows"].([]object)), p.report["work"], p.report["leaves"], len(p.claim), len(p.binding), time.Since(start))
	return p
}

func emptyProfile(t *testing.T, n int) documents {
	links := object{}
	for i := 0; i < n; i++ {
		links[fmt.Sprintf("link%d", i)] = "LAN"
	}
	return documents{"current": []byte("[]"), "candidate": []byte("[]"), "operator": encodeTest(t, object{"interfaces": links, "management": []object{}, "exceptions": []object{}, "forbidden": []object{}})}
}
func TestProfileVolumesScale(t *testing.T) {
	for _, n := range []int{0, 2, 12} {
		d := emptyProfile(t, n)
		p := verifyVolumes(t, d)
		rows := 2 * ((n+2)*(n+2) - 1)
		if len(p.report["rows"].([]object)) != rows || p.report["leaves"] != 3*rows || p.report["work"] != 45*rows {
			t.Fatal(n, "wrong size")
		}
	}
}

// Use independently specified labels, field names and decimal values.
type amounts [8]int

func checkAmounts(t *testing.T, r object, want amounts) {
	t.Helper()
	s := func(i int) string { return fmt.Sprint(want[i]) }
	counts := object{"added": s(0), "removed": s(1), "unauthorized": s(2), "missing_management": s(3), "isolation_violation": s(4)}
	impact := object{"same_action_new_index": s(5), "violating": s(6), "unauthorized_and_forbidden": s(7)}
	if !sameJSON(r["counts"], counts) || !sameJSON(r["impact"], impact) {
		t.Fatalf("row %v want %v", r, want)
	}
}

func TestProfileVolumes(t *testing.T) {
	d := docsFor(t, "profile-measure", "profile-approved", "profile-rejected", "profile-operator")
	check := func(want amounts) {
		t.Helper()
		p := verifyVolumes(t, d)
		rows := p.report["rows"].([]object)
		if len(rows) != 30 || p.report["schema"] != profileVolumes || p.report["status"] != nil {
			t.Fatal("expected 30 measurements without a verdict")
		}
		labels := []string{"absent", "other", "name:lan0", "name:wan0"}
		for k, r := range rows {
			slot := k/2 + 1
			if r["ingress"] != labels[slot/4] || r["egress"] != labels[slot%4] || r["family"] != 4+2*(k%2) {
				t.Fatal(k, r)
			}
			if k == 23 {
				checkAmounts(t, r, want)
			} else {
				checkAmounts(t, r, amounts{})
			}
		}
	}
	check(amounts{1, 0, 0, 0, 1, 0, 1, 0})
	d["candidate"], d["current"] = d["current"], d["candidate"]
	check(amounts{0, 1})
	d["candidate"], d["current"] = d["current"], d["candidate"]
	op := document(d["operator"]).(object)
	op["exceptions"] = array(op["exceptions"])[:2]
	d["operator"] = encodeTest(t, op)
	check(amounts{1, 0, 1, 0, 1, 0, 1, 1})
}

// The same decision changes its original position, including implicit deny.
func TestProfileVolumesWinners(t *testing.T) {
	d := docsFor(t, "profile-measure", "current", "profile-approved", "profile-operator")
	checkAmounts(t, verifyVolumes(t, d).report["rows"].([]object)[23], amounts{5: 1})
	d = emptyProfile(t, 0)
	a := object{"src": "192.0.2.1/32", "dst": "192.0.2.2/32", "protocol": "tcp", "sport": []int{0, 0}, "dport": []int{65535, 65535}, "action": "permit"}
	b := object{"src": "::1/128", "dst": "::2/128", "protocol": "icmpv6", "action": "permit"}
	d["current"] = encodeTest(t, []object{a})
	d["candidate"] = encodeTest(t, []object{b, a})
	for k, r := range verifyVolumes(t, d).report["rows"].([]object) {
		if k%2 == 0 {
			checkAmounts(t, r, amounts{5: 1})
		} else {
			checkAmounts(t, r, amounts{0: 1, 2: 1, 6: 1})
		}
	}
}

func TestProfileVolumesIPv4(t *testing.T) {
	ctx := context.Background()
	d := docsFor(t, "profile-measure", "current", "candidate", "operator")
	e := Engine{input: sample(string(d["current"]), string(d["candidate"]), string(d["operator"])), budget: DefaultBudget}
	ipv4, err := e.measurement(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !testing.Short() {
		if _, err := e.Measure(ctx, ".."); err != nil {
			t.Fatal(err)
		}
	}
	op := document(d["operator"]).(object)
	op["interfaces"] = object{}
	d["operator"] = encodeTest(t, op)
	for _, r := range verifyVolumes(t, d).report["rows"].([]object) {
		if r["family"] == 6 {
			checkAmounts(t, r, amounts{})
			continue
		}
		if !sameJSON(r["counts"], ipv4.report["counts"]) || !sameJSON(r["impact"], ipv4.report["impact"]) {
			t.Fatal(r, ipv4.report)
		}
	}
}

func TestProfileVolumesBoundaries(t *testing.T) {
	d := emptyProfile(t, 0)
	wide := object{"direction": "output", "oif": "other", "src": "::1/0", "dst": "::2/0", "protocol": "tcp", "sport": []int{0, 65535}, "dport": []int{0, 65535}, "action": "permit"}
	d["candidate"] = encodeTest(t, []object{wide})
	rows := verifyVolumes(t, d).report["rows"].([]object)
	full := new(big.Int).Lsh(big.NewInt(1), 288).String()
	for k, r := range rows {
		if k != 1 {
			checkAmounts(t, r, amounts{})
			continue
		}
		c := r["counts"].(object)
		if c["added"] != full || c["unauthorized"] != full || r["impact"].(object)["violating"] != full {
			t.Fatal(r)
		}
	}
	wide["src"] = "::1/128"
	wide["dst"] = "::2/128"
	wide["sport"] = []int{0, 0}
	d["current"] = encodeTest(t, []object{wide})
	wide["dport"] = []int{0, 65534}
	d["candidate"] = encodeTest(t, []object{wide})
	checkAmounts(t, verifyVolumes(t, d).report["rows"].([]object)[1], amounts{1: 1})
}

// A small independent enumeration. One family violates unauthorized access
// before a second family hits isolation. Both must appear in the same cell.
func TestProfileVolumesGuards(t *testing.T) {
	d := emptyProfile(t, 0)
	v4 := object{"direction": "forward", "iif": "!name:wan0", "oif": "!zone:WAN", "src": "192.0.2.1/32", "dst": "192.0.2.2/31", "protocol": "udp", "action": "permit", "sport": []int{0, 1}, "dport": []int{65534, 65535}}
	v6 := object{"direction": "forward", "iif": "name:lan0", "oif": "name:lan0", "src": "::1/128", "dst": "::2/128", "protocol": "icmpv6", "action": "permit"}
	d["candidate"] = encodeTest(t, []object{v4, v6})
	op := document(d["operator"]).(object)
	exception, forbidden, required := maps.Clone(v4), maps.Clone(v4), maps.Clone(v4)
	exception["dst"] = "192.0.2.2/32"
	forbidden["sport"] = []int{1, 1}
	required["dport"] = []int{65533, 65535}
	op["exceptions"] = []object{v6, exception}
	op["forbidden"] = []object{v6, forbidden}
	op["management"] = []object{required}
	for _, zones := range []object{{"lan0": "LAN", "wan0": "WAN"}, {"lan0": "WAN", "wan0": "LAN"}} {
		op["interfaces"] = zones
		d["operator"] = encodeTest(t, op)
		rows := verifyVolumes(t, d).report["rows"].([]object)
		for _, r := range rows {
			in, out := r["ingress"].(string), r["egress"].(string)
			var want amounts
			if r["family"] == 4 && in != "absent" && out != "absent" && in != "name:wan0" && zones[strings.TrimPrefix(out, "name:")] != "WAN" {
				for dst := 2; dst <= 3; dst++ {
					for sport := 0; sport <= 1; sport++ {
						for dport := 65533; dport <= 65535; dport++ {
							if dport == 65533 {
								want[3]++
								want[6]++
								continue
							}
							want[0]++
							if dst != 2 {
								want[2]++
							}
							if sport == 1 {
								want[4]++
							}
							if dst != 2 || sport == 1 {
								want[6]++
							}
							if dst != 2 && sport == 1 {
								want[7]++
							}
						}
					}
				}
			}
			if r["family"] == 6 && in == "name:lan0" && out == in {
				want = amounts{0: 1, 4: 1, 6: 1}
			}
			checkAmounts(t, r, want)
		}
	}
}

func TestProfileVolumesLimits(t *testing.T) {
	d := docsFor(t, "profile-measure", "profile-approved", "profile-rejected", "profile-operator")
	ctx := context.Background()
	p := verifyVolumes(t, d)
	need := p.report["work"].(int)
	q, err := generate(ctx, "profile-measure", d, need)
	if err != nil || !sameJSON(q.report["rows"], p.report["rows"]) || q.report["work"] != need || q.report["leaves"] != p.report["leaves"] || p.claim != q.claim || p.binding != q.binding {
		t.Fatal("different exact budget result", err)
	}
	rejectModel(t, "profile-measure", d, need-1)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if q, err := generate(cancelled, "profile-measure", d, need); err == nil || q.report != nil {
		t.Fatal("cancelled measurement returned data")
	}
	if result, err := p.finish(cancelled, d, proofIDs{}); err != context.Canceled || result != nil {
		t.Fatal("late cancellation returned counts")
	}
	for _, field := range []*string{&q.claim, &q.binding} {
		original := *field
		*field = strings.Repeat(" ", (4<<20)+1)
		if got, err := q.check(ctx, "..", d); got != nil || err == nil || err.Error() != "proof size limit" {
			t.Fatal("oversized evidence returned counts", err)
		}
		*field = original
	}
	if !testing.Short() {
		q.claim = strings.Replace(q.claim, "mask_at_0_1 = refl", "mask_at_0_1 = false", 1)
		if got, err := q.check(ctx, "..", d); got != nil || err == nil || !strings.Contains(err.Error(), "AnTT check incomplete") {
			t.Fatal("failed proof returned counts", err)
		}
	}
	d = emptyProfile(t, 12)
	d["candidate"] = []byte(`[{"src":"::1/128","dst":"::2/128","protocol":"udp","sport":[1,1],"dport":[2,2],"action":"permit"}]`)
	if q, err := generate(ctx, "profile-measure", d, DefaultBudget); err == nil || err.Error() != "profile leaf limit" || q.report != nil {
		t.Fatal("missing global leaf limit", err)
	}
	rejectModel(t, "profile-measure", emptyProfile(t, 13), DefaultBudget)
}

func TestProfileVolumesSnapshot(t *testing.T) {
	d := emptyProfile(t, 0)
	dir := t.TempDir()
	write := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, d[name], 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ctx := context.Background()
	inputs := Files{write("current"), write("candidate"), write("operator")}
	e, err := NewEngine(ctx, inputs, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	for k := range d {
		if err := os.Remove(filepath.Join(dir, k)); err != nil {
			t.Fatal(err)
		}
	}
	if !testing.Short() {
		report, err := e.MeasureProfile(ctx, "..")
		if err != nil || !sameJSON(report["input_sha256"], d.hashes()) {
			t.Fatal("lost snapshot", err)
		}
	}
}

func TestProfileVolumesEvidence(t *testing.T) {
	d := emptyProfile(t, 0)
	d["current"] = []byte("[" + top + "]")
	d["candidate"] = []byte("[" + ping + "," + top + "]")
	p := verifyVolumes(t, d)
	// The TCP deny moves from index 0 to 1. Its action is unchanged.
	rejectProof(t, p, strings.Replace(p.claim, "(true ∷ [])", "(false ∷ [])", 1), p.binding, "mask_at_0_1")
	// Change the winner count everywhere, including the submitted table.
	change := func(s string) string {
		return strings.ReplaceAll(s, " 0 0 1 18446744073709551616 0)", " 0 0 0 18446744073709551616 0)")
	}
	rejectProof(t, p, change(p.claim), change(p.binding), "at_0_1 = measured")
	// Try to relabel a zero row or omit it from the submitted grid.
	const zero = "(result 0 1 6 (totals 0 0 0 0 0 0 0 0))"
	rejectProof(t, p, p.claim, strings.Replace(p.binding, zero, strings.Replace(zero, "0 1 6", "1 0 6", 1), 1), "verified = complete")
	rejectProof(t, p, p.claim, strings.Replace(p.binding, zero+" ∷ ", "", 1), "verified = complete")
	// Change both normalized policies without changing their decisions or masks.
	// The direction is implied by the two selectors, and the final rule is shadowed.
	d["current"] = []byte("[]")
	d["candidate"] = []byte("[" + strings.Replace(ping, `"icmp"`, `"icmp","direction":"input","iif":"other","oif":"absent"`, 1) + "," + entire + "," + top + "]")
	p = verifyVolumes(t, d)
	for _, tc := range []struct{ from, to, goal string }{
		{"path = 1", "path = 0", "guards_candidate"},
		{"src = 4294967295", "src = 4294967294", "predicates_candidate"},
	} {
		rejectProof(t, p, strings.ReplaceAll(p.claim, tc.from, tc.to), strings.Replace(p.binding, tc.from, tc.to, 1), tc.goal)
	}
}

func TestProfileVolumesInvalid(t *testing.T) {
	for _, suffix := range []string{`{}`, strings.Replace(entire, "/0", "/33", 1), strings.Replace(entire, `"tcp"`, `"tcp","iif":"name:missing"`, 1), strings.Replace(entire, `"tcp"`, `"tcp","direction":"input","oif":"other"`, 1)} {
		for _, key := range names {
			d := emptyProfile(t, 0)
			bad := []byte("[" + entire + "," + suffix + "]")
			if key == "current" || key == "candidate" {
				d[key] = bad
			} else {
				op := document(d["operator"]).(object)
				op[key] = document(bad)
				d["operator"] = encodeTest(t, op)
			}
			rejectModel(t, "profile-measure", d, DefaultBudget)
		}
	}
}
