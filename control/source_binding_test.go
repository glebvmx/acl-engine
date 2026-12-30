// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func TestExecutionSource(t *testing.T) {
	// This base accepts both ports. Even a perfect trace does not establish
	// that the schedule ran against the packet in the original query.
	d := documents{
		"snapshot": []byte(`{"interfaces":{"lan0":"A","lan1":"B"},"chains":[
			{"name":"local","family":"inet","hook":"input","priority":0,"policy":"accept","rules":[]}]}`),
		"query": []byte(`{"iif":"name:lan0","oif":"absent","src":"2001:db8::2","dst":"2001:db8::1",
			"protocol":"udp","sport":43000,"dport":42000,"expected":"accept"}`),
	}
	p := modelCase(t, "execution", d, "MATCH")
	t.Run("packet", func(t *testing.T) {
		for _, tc := range []struct{ from, to, claim string }{
			{"dport = 42000", "dport = 42001", "query_dport"},
			{"path = pair 2 0", "path = pair 3 0", "query_path"},
			{"zones = 2 ∷ 3 ∷ []", "zones = 3 ∷ 2 ∷ []", "query_zones"},
			{"dst = 42540766411282592856903984951653826561", "dst = 42540766411282592856903984951653826562", "query_dst"},
		} {
			rejectProof(t, p, replaceRouteText(t, p.claim, tc.from, tc.to),
				replaceRouteText(t, p.binding, tc.from, tc.to), tc.claim)
		}
	})
	t.Run("expected", func(t *testing.T) {
		// Replace both expectations and update both computed agreement
		// flags, leaving the input hashes and actual verdict untouched.
		change := func(doc, key string) string {
			doc = replaceRouteText(t, doc, key+"_expected = true", key+"_expected = false")
			s := "agrees " + key + "_expected (run " + key + "_packet " + key + "_bases) ≡ "
			return replaceRouteText(t, doc, s+"true", s+"false")
		}
		rejectProof(t, p, change(p.claim, "model"), change(p.binding, "input"), "query_expected")
	})
}

func TestRouteOutputs(t *testing.T) {
	t.Run("routing", func(t *testing.T) {
		// Omit the second safe next hop from the selected row everywhere,
		// including the lookup result and the source table before sorting.
		d := routeDocs(t, "primary")
		table := document(d["routes"]).(object)
		array(table["routes"])[2].(object)["via"] = []string{"tun0", "tun1"}
		pinRoute(t, d, table)
		p := modelCase(t, "routing", d, "PASS")
		omit := func(doc string) string {
			return replaceRouteText(t, doc, "outputs = 3 ∷ 4 ∷ []", "outputs = 3 ∷ []")
		}
		claim := replaceRouteText(t, omit(p.claim), "lookup policy_flow policy_table ≡ 3 ∷ 4 ∷ []", "lookup policy_flow policy_table ≡ 3 ∷ []")
		rejectProof(t, p, claim, omit(p.binding), "outputs_complete")
	})
	t.Run("forwarding", func(t *testing.T) {
		// Change both copies of an unused row. All route winners and
		// translated packets for the declared IPv4 flows still agree.
		d := forwardDocs(t, "approved")
		table := document(d["routes"]).(object)
		table["routes"] = append(array(table["routes"]), object{
			"prefix": "::/0", "metric": 1, "via": []string{"wan0", "lan0"},
		})
		pinForwarding(t, d, document(d["bindings"]).(object), table)
		p := modelCase(t, "forwarding", d, "PASS")
		swap := func(doc string) string {
			return replaceRouteText(t, doc, "outputs = 3 ∷ 2 ∷ []", "outputs = 2 ∷ 3 ∷ []")
		}
		rejectProof(t, p, swap(p.claim), swap(p.binding), "outputs_complete")
	})
}
