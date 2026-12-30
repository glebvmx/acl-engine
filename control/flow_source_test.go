// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func TestRouteQueryBinding(t *testing.T) {
	// Keep both normalized modules consistent, including the FAIL witness.
	// The route, policy decisions and input hashes do not change.
	for _, tc := range []struct {
		name, status, from, to, claim string
		input                         documents
	}{
		{"ingress", "PASS", "input = 2", "input = 5", "route_input", routeDocs(t, "primary")},
		{"sport", "PASS", "sport = 43000", "sport = 43001", "route_sport", routeDocs(t, "primary")},
		{"ipv6-witness", "FAIL", "dst = " + addrNumber(parseAddr(wan6+"20")).String(),
			"dst = " + addrNumber(parseAddr(wan6+"21")).String(), "route_dst", ipv6RouteDocs(t, "fallback")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := modelCase(t, "routing", tc.input, tc.status)
			rejectProof(t, p, replaceRouteText(t, p.claim, tc.from, tc.to),
				replaceRouteText(t, p.binding, tc.from, tc.to), tc.claim)
		})
	}
}

func TestActiveIngress(t *testing.T) {
	// Withdraw an ingress-only link in the source projection. No output,
	// packet or selected route changes, even for the asymmetric return leg.
	check := func(t *testing.T, d documents, mode, status, name string) {
		t.Helper()
		p := modelCase(t, mode, d, status)
		v, _ := networkPolicies(d, mode == "forwarding")
		table := document(d["routes"]).(object)
		table["links"].(object)[name].(object)["up"] = false
		source := "source_rows"
		if mode == "forwarding" {
			source = "submitted_source"
		}
		before := bindRouteOutputs(v, d["routes"], source)
		after := bindRouteOutputs(v, encodeTest(t, table), source)
		rejectProof(t, p, p.claim, replaceRouteText(t, p.binding, before, after), "ingress_up")
	}
	t.Run("routing", func(t *testing.T) {
		check(t, routeDocs(t, "primary"), "routing", "PASS", "lan0")
	})
	t.Run("forward", func(t *testing.T) {
		check(t, splitForwarding(t), "forwarding", "PASS", "lan0")
	})
	t.Run("reply", func(t *testing.T) {
		// Only the second reply uses wan2. Its missing management permit
		// still needs a valid ingress even though the policy fails.
		d := splitForwarding(t)
		op := document(d["operator"]).(object)
		op["interfaces"].(object)["wan2"] = "WAN"
		d["operator"] = encodeTest(t, op)
		table := document(d["routes"]).(object)
		table["links"].(object)["wan2"] = object{"kind": "wan", "up": true}
		bindings := document(d["bindings"]).(object)
		targets := array(array(bindings["flows"])[0].(object)["targets"])
		targets[1].(object)["return_path"].(object)["iif"] = "wan2"
		pinForwarding(t, d, bindings, table)
		check(t, d, "forwarding", "FAIL", "wan2")
	})
}
