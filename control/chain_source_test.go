// SPDX-License-Identifier: Apache-2.0

package control

import (
	"strings"
	"testing"
)

// The query only runs send. Changing the other base and its shared target
// in both modules preserves the verdict, trace, input hashes and ordering.
func TestExecutionChainBinding(t *testing.T) {
	d := documents{
		"snapshot": []byte(`{"interfaces":{"lan0":"LAN","wan0":"WAN"},"chains":[
			{"name":"send","family":"ip","hook":"output","priority":0,"policy":"accept","rules":[]},
			{"name":"check","family":"ip6","rules":[{"op":"drop","match":{"iif":"zone:LAN",
				"src":"::/0","dst":"::ff/121","protocol":"tcp","sport":[0,65535],"dport":[443,443]}}]},
			{"name":"receive","family":"ip6","hook":"input","priority":-7,"policy":"drop","rules":[
				{"op":"jump","target":"check"},{"op":"goto","target":"check"},{"op":"continue"},{"op":"return"}]}]}`),
		"query": []byte(`{"iif":"absent","oif":"name:wan0","src":"192.0.2.1","dst":"198.51.100.1",
			"protocol":"udp","sport":43000,"dport":42000,"expected":"accept"}`),
	}
	p := modelCase(t, "execution", d, "MATCH")
	for _, tc := range []struct{ name, from, to, goal string }{
		{"family", "family = 6; hook = 2", "family = 0; hook = 2", "schedule"},
		{"hook", "hook = 2", "hook = 3", "schedule"},
		{"priority", "priority = 2147483641", "priority = 0", "schedule"},
		{"policy", "policy = false", "policy = true", "schedule"},
		{"fallback", "event = 0", "event = 1", "schedule"},
		{"body", "body = @_code_5", "body = @_code_4", "schedule"},
		{"return", "branch 1 unconditional leave", "branch 1 unconditional (verdict true)", "rule_1"},
		{"continue", "branch 2 unconditional @_code_1", "branch 2 unconditional leave", "rule_2"},
		{"guard", "ingress = in_zone 2 false", "ingress = in_zone 2 true", "rule_3"},
		{"predicate", "dport_hi = 443", "dport_hi = 444", "rule_3"},
		{"verdict", "(verdict false) leave", "(verdict true) leave", "rule_3"},
		{"goto", "branch 4 unconditional @_code_3", "branch 4 unconditional @_code_2", "rule_4"},
		{"jump", "(jump @_code_3 @_code_4)", "(jump @_code_3 @_code_2)", "rule_5"},
		{"label", "receive/check/0/drop", "receive/check/0/accept", "labels"},
		{"inventory", "lan0/LAN", "lan0/WAN", "inventory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := func(doc, key string) string {
				from := strings.ReplaceAll(tc.from, "@", key)
				to := strings.ReplaceAll(tc.to, "@", key)
				// Leave the later, independent source projection intact.
				result := strings.Replace(doc, from, to, 1)
				if result == doc {
					t.Fatal("missing mutation target", from)
				}
				return result
			}
			rejectProof(t, p, change(p.claim, "model"), change(p.binding, "input"), "chain_"+tc.goal)
		})
	}
}
