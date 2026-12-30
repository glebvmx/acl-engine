// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

// Change guards in both normalized modules. Each query, decision, trace
// and input digest still agrees. The independent source list must differ.
func TestPolicyGuardBinding(t *testing.T) {
	change := func(t *testing.T, p proposal, from, to, goal string) {
		t.Helper()
		rejectProof(t, p, replaceRouteText(t, p.claim, from, to),
			replaceRouteText(t, p.binding, from, to), "guards_"+goal)
	}
	unused := object{"action": "deny", "src": "::/0", "dst": "::/0", "protocol": "icmpv6",
		"direction": "forward", "iif": "!name:lan0", "oif": "!zone:WAN"}
	t.Run("profile", func(t *testing.T) {
		d := documents{
			"current":   []byte("[]"),
			"candidate": encodeTest(t, []object{unused}),
			"operator":  []byte(`{"interfaces":{"wan0":"WAN","lan0":"LAN"},"exceptions":[],"management":[],"forbidden":[]}`),
		}
		change(t, modelCase(t, "profile", d, "PASS"),
			"guard = record { path = 2", "guard = record { path = 0", "candidate")
	})
	t.Run("translation", func(t *testing.T) {
		d := natDocs(t, "approved")
		op := document(d["operator"]).(object)
		op["management"] = []object{unused}
		d["operator"] = encodeTest(t, op)
		const prefix = "management = record { guard = record { path = 2; ingress = "
		change(t, modelCase(t, "translation", d, "PASS"),
			prefix+"named 2 true", prefix+"named 2 false", "management")
	})
	t.Run("routing", func(t *testing.T) {
		// The selected tunnel belongs to neither the WAN nor the LAN.
		const prefix = "guard = record { path = 0; ingress = any_side; egress = "
		change(t, modelCase(t, "routing", routeDocs(t, "primary"), "PASS"),
			prefix+"in_zone 4 false", prefix+"in_zone 2 false", "forbidden")
	})
	t.Run("execution", func(t *testing.T) {
		// Change the skipped IPv4 rule in the lowered program and source
		// entries. The IPv6 query still picks the third rule.
		d := docsFor(t, "execution", "acl-chain", "acl-query")
		const suffix = "; egress = any_side }; predicate = record { family = 4"
		change(t, modelCase(t, "execution", d, "MATCH"),
			"ingress = in_zone 2 false"+suffix, "ingress = other"+suffix, "acl")
	})
	t.Run("forwarding", func(t *testing.T) {
		d := forwardDocs(t, "rejected")
		op := document(d["operator"]).(object)
		op["exceptions"].(object)["invalid"] = []object{unused}
		d["operator"] = encodeTest(t, op)
		const prefix = "guard = record { path = 2; ingress = named 2 true; egress = "
		change(t, modelCase(t, "forwarding", d, "FAIL"),
			prefix+"in_zone 3 true", prefix+"named 3 true", "invalid_exceptions")
	})

	d := docsFor(t, "tracking", "tracking-current", "tracking-approved", "tracking-operator")
	current := document(d["current"]).(object)
	for _, view := range trackingViews {
		current[view] = append([]any{unused}, array(current[view])...)
	}
	d["current"] = encodeTest(t, current)
	p := modelCase(t, "tracking", d, "PASS")
	for _, view := range trackingViews {
		t.Run(view, func(t *testing.T) {
			prefix := "_" + view + " = record {\n  zones = 2 ∷ 3 ∷ [];\n  current = record { guard = record { path = 2; ingress = "
			change(t, p, prefix+"named 2 true", prefix+"named 3 true", view+"_current")
		})
	}
}
