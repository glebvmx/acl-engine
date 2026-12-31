// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

// Alter only the ranked lists in both modules. Every winning row, input
// digest, original source list and observed packet decision stays intact.
func TestRankedSource(t *testing.T) {
	for _, tc := range []struct {
		name, mode, status string
		d                  documents
	}{
		{"omit-backup", "routing", "PASS", routeDocs(t, "primary")},
		{"alter-default", "routing", "PASS", ipv6RouteDocs(t, "primary")},
		{"duplicate-local", "forwarding", "PASS", forwardDocs(t, "approved")},
		{"swap-tie", "forwarding", "FAIL", forwardDocs(t, "rejected")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := modelCase(t, tc.mode, tc.d, tc.status)
			v, _ := networkPolicies(tc.d, tc.mode == "forwarding")
			table := parseRoutes(v, tc.d["routes"])
			before := table.term()
			rows := table.rows
			switch tc.name {
			case "omit-backup":
				table.rows = append(rows[:2], rows[3:]...)
			case "alter-default":
				rows[1].metric++
			case "duplicate-local":
				rows[1] = rows[0]
			case "swap-tie":
				rows[0], rows[1] = rows[1], rows[0]
			}
			change := func(text, name string) string {
				key := name + "_table = "
				return replaceRouteText(t, text, key+before+"\n", key+table.term()+"\n")
			}
			name := "policy"
			if tc.mode == "forwarding" {
				name = "snapshot"
			}
			rejectProof(t, p, change(p.claim, name), change(p.binding, "submitted"), "ranked_complete")
		})
	}
}

// Each row must move past the entire suffix. Include both metric limits
// and keep the only winning tunnel at the last legal source position.
func TestRankedReverseLimit(t *testing.T) {
	d := routeDocs(t, "primary")
	table := document(d["routes"]).(object)
	rows := make([]object, 128)
	for i := range rows {
		rows[i] = object{"prefix": "203.0.113.0/24", "metric": 127 - i, "via": []string{"wan0"}}
	}
	rows[0]["metric"] = 1<<32 - 1
	rows[127]["via"] = []string{"tun0"}
	table["routes"] = rows
	pinRoute(t, d, table)
	p := modelCase(t, "routing", d, "PASS")
	if p.report["route_index"] != 127 || p.report["metric"] != 0 {
		t.Fatal(p.report)
	}
}
