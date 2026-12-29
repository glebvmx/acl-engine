// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"strings"
	"testing"
)

// Simulate a sorter dropping the best match in both generated modules.
// Keep the submitted rows and hashes intact. The substitute really occurs
// at its asserted source position and has exactly the same next hop.
func TestRouteOmission(t *testing.T) {
	check := func(t *testing.T, d documents, status string, winner, replacement int) {
		t.Helper()
		p := modelCase(t, "routing", d, status)
		if p.report["route_index"] != winner {
			t.Fatal(p.report)
		}
		v, _ := networkPolicies(d, false)
		source := sourceRoutes(v, d["routes"])
		drop := dropRankedRow(t, source, winner)
		claim := drop(p.claim, "policy")
		binding := drop(p.binding, "submitted")
		const pick = "picked policy_flow policy_table ≡ "
		claim = replaceRouteText(t, claim, pick+source.rows[winner].term(), pick+source.rows[replacement].term())
		binding = replaceRouteText(t, binding, format("at_position %d source_rows", winner),
			format("at_position %d source_rows", replacement))
		rejectProof(t, p, claim, binding, "source_optimal")
	}
	t.Run("routing", func(t *testing.T) {
		d := routeDocs(t, "primary")
		table := document(d["routes"]).(object)
		array(table["routes"])[1].(object)["via"] = []string{"tun0"}
		pinRoute(t, d, table)
		check(t, d, "PASS", 2, 1)
	})
	t.Run("ipv6", func(t *testing.T) {
		// The default has a lower metric but a shorter matching prefix.
		d := ipv6RouteDocs(t, "primary")
		table := document(d["routes"]).(object)
		array(table["routes"])[1].(object)["via"] = []string{"wan0"}
		pinRoute(t, d, table)
		check(t, d, "FAIL", 1, 0)
	})
	for _, tc := range []struct {
		leg     string
		index   int
		status  string
		fixture func(*testing.T) documents
	}{
		// Only the second target uses source row 4. Checking just the
		// first choice would accept the corrupted forward table.
		{"forward", 4, "PASS", splitForwarding},
		{"return", 2, "FAIL", func(t *testing.T) documents { return forwardDocs(t, "rejected") }},
	} {
		t.Run(tc.leg, func(t *testing.T) {
			d := tc.fixture(t)
			table := document(d["routes"]).(object)
			rows := array(table["routes"])
			winner := rows[tc.index].(object)
			table["routes"] = append(rows, object{"prefix": winner["prefix"], "via": winner["via"], "metric": 1})
			pinForwarding(t, d, document(d["bindings"]).(object), table)
			p := modelCase(t, "forwarding", d, tc.status)
			if tc.leg == "forward" {
				paths := p.report["paths"].([]object)
				if len(paths) != 2 || paths[0]["route_index"] != 3 || paths[1]["route_index"] != tc.index {
					t.Fatal("expected an independent second target", paths)
				}
			}
			v, _ := networkPolicies(d, true)
			drop := dropRankedRow(t, sourceRoutes(v, d["routes"]), tc.index)
			remove := func(text, name string) string {
				return replaceRouteText(t, drop(text, name),
					format("at_position %d %s_source", tc.index, name), format("at_position %d %s_source", len(rows), name))
			}
			rejectProof(t, p, remove(p.claim, "snapshot"), remove(p.binding, "submitted"), tc.leg+"_optimal")
		})
	}
}

func dropRankedRow(t *testing.T, source routeTable, index int) func(string, string) string {
	t.Helper()
	table := source.ranked()
	full := table.term()
	var kept []route
	for _, row := range table.rows {
		if row.index != index {
			kept = append(kept, row)
		}
	}
	table.rows = kept
	return func(text, name string) string {
		prefix := name + "_table = "
		return replaceRouteText(t, text, prefix+full+"\n", prefix+table.term()+"\n")
	}
}

func replaceRouteText(t *testing.T, text, from, to string) string {
	t.Helper()
	if !strings.Contains(text, from) {
		t.Fatal("missing route mutation target", from)
	}
	return strings.ReplaceAll(text, from, to)
}

func TestForwardingRouteBounds(t *testing.T) {
	d := forwardingBoundary(t)
	bindings := document(d["bindings"]).(object)
	row := array(bindings["flows"])[0].(object)
	bindings["flows"] = []object{row}
	targets := make([]object, 32)
	for i := range targets {
		targets[i] = object{"address": wanIP, "port": 43000 + i}
	}
	row["targets"] = targets

	// The last two source rows must win against all matching defaults.
	table := document(d["routes"]).(object)
	rows := array(table["routes"])
	full := rows[:2:2]
	for i := 0; i < 124; i++ {
		full = append(full, object{"prefix": "0.0.0.0/0", "metric": i, "via": []string{"wan0"}})
	}
	full = append(full, rows[2:]...)
	table["routes"] = full
	pinForwarding(t, d, bindings, table)
	p := modelCase(t, "forwarding", d, "PASS")
	paths := p.report["paths"].([]object)
	if len(paths) != 32 {
		t.Fatal("incomplete forwarding paths", len(paths))
	}
	for i, path := range paths {
		if path["route_index"] != 127 || path["reply_route_index"] != 126 ||
			path["forward"].(object)["dport"] != uint64(43000+i) {
			t.Fatal("wrong choice or route", i, path)
		}
	}
	table["routes"] = append(full, object{"prefix": "::/0", "metric": 1, "via": []string{"lan0"}})
	pinForwarding(t, d, bindings, table)
	wantForwardRefusal(t, d, "route limit")
}

func TestForwardingWithdrawal(t *testing.T) {
	d := splitForwarding(t)
	bindings := document(d["bindings"]).(object)
	table := document(d["routes"]).(object)
	tunnel := table["links"].(object)["wan1"].(object)
	tunnel["kind"] = "tunnel"
	table["routes"] = append(array(table["routes"]), object{
		"prefix": "203.0.113.0/24", "metric": 10, "via": []string{"wan0"},
	})
	pinForwarding(t, d, bindings, table)
	check := func(generation, index int, oif string) {
		t.Helper()
		r := modelCase(t, "forwarding", d, "PASS").report
		paths := r["paths"].([]object)
		if r["generation"] != generation || len(paths) != 2 || paths[0]["route_index"] != 3 ||
			paths[1]["route_index"] != index || paths[1]["oif"] != oif || paths[1]["reply_route_index"] != 2 ||
			paths[1]["reply_iif"] != "name:wan0" || paths[1]["reply_oif"] != "name:lan1" {
			t.Fatal(r)
		}
	}
	check(7, 4, "name:wan1")
	table["generation"] = 8
	tunnel["up"] = false
	// Correct digests alone cannot authorize a stale generation or path.
	pinForwarding(t, d, bindings, table)
	wantForwardRefusal(t, d, "stale forwarding evidence")
	pin := document(d["pin"]).(object)
	pin["generation"] = 8
	d["pin"] = encodeTest(t, pin)
	wantForwardRefusal(t, d, "ambiguous or inconsistent forwarding route")
	flow := array(bindings["flows"])[0].(object)
	array(flow["targets"])[1].(object)["oif"] = "wan0"
	pinForwarding(t, d, bindings, table)
	check(8, 5, "name:wan0")
}

func wantForwardRefusal(t *testing.T, d documents, reason string) {
	t.Helper()
	p, err := generate(context.Background(), "forwarding", d, DefaultBudget)
	if err == nil || err.Error() != reason || p.report != nil {
		t.Fatal("expected refusal", reason, err)
	}
}
