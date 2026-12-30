// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

// Mutate the same predicate in both modules without changing the checked
// decision. Only the independently projected source list should disagree.
func TestPolicyPredicateBinding(t *testing.T) {
	change := func(t *testing.T, p proposal, term, from, to, goal string) {
		t.Helper()
		changed := replaceRouteText(t, term, from, to)
		rejectProof(t, p, replaceRouteText(t, p.claim, term, changed),
			replaceRouteText(t, p.binding, term, changed), "predicates_"+goal)
	}
	const start = "predicate = record { family = "
	t.Run("profile", func(t *testing.T) {
		// The first deny shadows the permit completely.
		d := documents{
			"current":   []byte("[]"),
			"candidate": []byte(`[{"action":"deny","src":"::/0","dst":"::/0","protocol":"icmpv6"},{"action":"permit","src":"::/0","dst":"::/0","protocol":"icmpv6"}]`),
			"operator":  []byte(`{"interfaces":{},"exceptions":[],"management":[],"forbidden":[]}`),
		}
		const term = start + "6; rule = record { src = 0; src_prefix = 0; dst = 0; dst_prefix = 0; protocol = 58; sport_lo = 0; sport_hi = 65535; dport_lo = 0; dport_hi = 65535; permit = true"
		change(t, modelCase(t, "profile", d, "PASS"), term, "true", "false", "candidate")
	})
	t.Run("translation", func(t *testing.T) {
		d := natDocs(t, "approved")
		op := document(d["operator"]).(object)
		op["management"] = []object{{"action": "deny", "src": "10.0.0.129/024", "dst": "198.51.100.231/24", "protocol": "icmp"}}
		d["operator"] = encodeTest(t, op)
		const term = start + "4; rule = record { src = 167772160; src_prefix = 24"
		change(t, modelCase(t, "translation", d, "PASS"), term, "24", "25", "management")
	})
	t.Run("routing", func(t *testing.T) {
		d := routeDocs(t, "primary")
		op := document(d["operator"]).(object)
		op["forbidden"] = []object{{"action": "permit", "src": "::/0", "dst": "::ff/121", "protocol": "icmpv6"}}
		d["operator"] = encodeTest(t, op)
		const term = start + "6; rule = record { src = 0; src_prefix = 0; dst = 128"
		change(t, modelCase(t, "routing", d, "PASS"), term, "128", "0", "forbidden")
	})
	t.Run("execution", func(t *testing.T) {
		d := docsFor(t, "execution", "acl-chain", "acl-query")
		const term = start + "4; rule = record { src = 2130706433; src_prefix = 32; dst = 2130706433; dst_prefix = 32; protocol = 17"
		change(t, modelCase(t, "execution", d, "MATCH"), term, "protocol = 17", "protocol = 6", "acl")
	})
	const tcp = start + "4; rule = record { src = 0; src_prefix = 0; dst = 0; dst_prefix = 0; protocol = 6"
	t.Run("forwarding", func(t *testing.T) {
		d := forwardDocs(t, "rejected")
		op := document(d["operator"]).(object)
		op["exceptions"].(object)["invalid"] = []object{{"action": "deny", "src": "0.0.0.0/0", "dst": "0.0.0.0/0",
			"protocol": "tcp", "sport": []int{0, 65535}, "dport": []int{0, 65535}}}
		d["operator"] = encodeTest(t, op)
		change(t, modelCase(t, "forwarding", d, "FAIL"), tcp, "family = 4", "family = 6", "invalid_exceptions")
	})

	// A UDP counterexample leaves each TCP entry irrelevant, even in the
	// selected view. Distinct upper bounds let us target one list at a time.
	d := docsFor(t, "tracking", "tracking-current", "tracking-rejected", "tracking-operator")
	current := document(d["current"]).(object)
	for i, view := range trackingViews {
		current[view] = append(array(current[view]), object{"action": "deny", "src": "0.0.0.0/0", "dst": "0.0.0.0/0",
			"protocol": "tcp", "sport": []int{10, 20}, "dport": []int{30, 40 + i}})
	}
	d["current"] = encodeTest(t, current)
	p := modelCase(t, "tracking", d, "FAIL")
	edits := [][2]string{
		{"sport_lo = 10", "sport_lo = 11"}, {"sport_hi = 20", "sport_hi = 19"},
		{"dport_lo = 30", "dport_lo = 31"}, {"dport_hi = 43", "dport_hi = 44"},
		{"dst_prefix = 0", "dst_prefix = 1"}, {"src = 0; src_prefix = 0", "src = 1; src_prefix = 32"},
	}
	for i, view := range trackingViews {
		t.Run(view, func(t *testing.T) {
			term := tcp + format("; sport_lo = 10; sport_hi = 20; dport_lo = 30; dport_hi = %d", 40+i)
			change(t, p, term, edits[i][0], edits[i][1], view+"_current")
		})
	}
}
