// SPDX-License-Identifier: Apache-2.0

package control

const forwardingImports = trackingImports + `from Prim.Native.Nat use ℕ
from Rattle.check_acl.crate.proofs.Translation use Choice, dnat, snat, masquerade
from Rattle.check_acl.crate.proofs.Routing use Route, picked, at_position, active_outputs
from Rattle.check_acl.crate.proofs.Forwarding use
  original_leg, return_leg, aligned, active_inputs, optimal_legs, Protected, approve_forward, deny_forward
`

// FORWARD runs after destination translation and before source translation.
// On a reply the inverse source translation has already taken place.
func (c choice) forwardLegs() (flow, flow) {
	require(c.kind != "redirect" && c.original.i != c.original.o && c.restored.i != c.restored.o, "expected a forwarded mapping")
	out := c.original
	if c.dnat() {
		out = c.translated
	}
	back := out
	back.i, back.o = c.restored.i, c.restored.o
	back.point = reverse(out.point)
	return out, back
}

func forwardModel(d documents, name string) string {
	v, views := networkPolicies(d, true)
	term := trackingDoc(d, v, views, name)
	source := sourceRoutes(v, d["routes"])
	table := source.ranked()
	term += format("abbrev pub %s_table : List Route\n%s_table = %s\n", name, name, table.term())
	term += format("abbrev pub %s_source : List Route\n%s_source = %s\n", name, name, source.term())
	var refs []string
	for i, c := range mappings(v, d["bindings"]) {
		k := format("%s_choice_%d", name, i)
		refs = append(refs, k)
		term += c.term(k)
		out, back := c.forwardLegs()
		term += format("pub %s_out : (original_leg %s).header ≡ %s\n%s_out = refl\n", k, k, out.header(), k)
		term += format("pub %s_back : (return_leg %s).header ≡ %s\n%s_back = refl\n", k, k, back.header(), k)
		a, _ := table.lookup(out)
		b, _ := table.lookup(back)
		term += format("pub %s_route : picked (original_leg %s) %s_table ≡ at_position %d %s_source\n%s_route = refl\n", k, k, name, a.index, name, k)
		term += format("pub %s_return : picked (return_leg %s) %s_table ≡ at_position %d %s_source\n%s_return = refl\n", k, k, name, b.index, name, k)
	}
	term += format("abbrev pub %s_choices : List Choice\n%s_choices = %s\n", name, name, list(refs))
	return term + modelHashes(d, name+"_network", "bindings", "routes", "pin")
}

func forwardingProposal(d documents) proposal {
	v, views := networkPolicies(d, true)
	table := parseRoutes(v, d["routes"])
	pin := fields(document(d["pin"]), "generation route_sha256 bindings_sha256")
	require(integer(pin["generation"], 1, 1<<63-1) == table.generation &&
		pin["route_sha256"] == digest(d["routes"]) && pin["bindings_sha256"] == digest(d["bindings"]), "stale forwarding evidence")
	choices := mappings(v, d["bindings"])
	require(len(choices) <= 32, "forwarding choice limit")
	var bad *forest
	var at, view int
	var paths []object
	for i, c := range choices {
		out, back := c.forwardLegs()
		a, _ := table.lookup(out)
		b, _ := table.lookup(back)
		require(len(a.outputs) == 1 && a.outputs[0] == out.o &&
			len(b.outputs) == 1 && b.outputs[0] == back.o, "ambiguous or inconsistent forwarding route")
		paths = append(paths, object{
			"kind": c.kind, "protocol": out.proto, "iif": v.label(out.i), "oif": v.label(out.o),
			"reply_iif": v.label(back.i), "reply_oif": v.label(back.o),
			"original": describe(c.original.point), "translated": describe(c.translated.point),
			"forward": describe(out.point), "reply": describe(back.point),
			"route_index": a.index, "reply_route_index": b.index,
		})
		// Even after a violation, validate the remaining path assumptions.
		for j, f := range []flow{out, out, back} {
			if hit := auditPoint(v, views[j], f); hit != nil && bad == nil {
				at, view, bad = i, j, hit
			}
		}
	}
	info := object{"schema": "forwarding/v1", "generation": table.generation, "paths": paths,
		"status": failed(bad != nil), "violations": badDetails(bad)}
	claim := forwardingImports + forwardModel(d, "snapshot") + `pub routes_ok : aligned snapshot_table snapshot_choices ≡ true
routes_ok = refl
`
	symbols := "approved"
	conclusion := "pub accepted : Protected submitted submitted_table submitted_choices\naccepted = approved\n"
	if bad == nil {
		claim += `pub approved : Protected snapshot snapshot_table snapshot_choices
approved = approve_forward snapshot snapshot_table snapshot_choices routes_ok refl
`
	} else {
		label := trackingViews[view]
		info["choice"], info["view"] = at, label
		leg := "original_leg"
		if view == 2 {
			leg = "return_leg"
		}
		claim += bad.refute("snapshot_"+label, false)
		claim += format("pub exact : witness ≡ (%s snapshot_choice_%d).header\nexact = refl\n", leg, at)
		path := format("snapshot_choice_%d.path", at)
		if view == 2 {
			path = format("snapshot_choice_%d.return_path", at)
		}
		claim += format("pub exact_path : context ≡ %s\nexact_path = refl\n", path)
		claim += `pub denied : Protected snapshot snapshot_table snapshot_choices → ⊥
denied = deny_forward snapshot snapshot_table snapshot_choices refl
`
		symbols = "denied, witness, context"
		conclusion = bad.refute("submitted_"+label, true) + "pub refused : Protected submitted submitted_table submitted_choices → ⊥\nrefused = denied\n"
	}
	link := forwardingImports + rankImports + "from Rattle.check_acl.crate.proofs.Certificate use snapshot, snapshot_hashes, snapshot_new_links, snapshot_new_zones, snapshot_choices, snapshot_table, snapshot_source, snapshot_network_hashes, " + symbols + "\n"
	link += forwardModel(d, "submitted") + equalities("submitted", "snapshot", "", "_hashes", "_new_links", "_new_zones", "_choices", "_table", "_source", "_network_hashes")
	link += bindPolicyInputs(v, d, true)
	link += bindChoices(v, d["bindings"])
	link += bindRouteOutputs(v, d["routes"], "submitted_source")
	link += `pub ingress_up : active_inputs active_links submitted_choices ≡ true
ingress_up = refl
pub forward_optimal : optimal_legs original_leg submitted_table submitted_source submitted_choices ≡ true
forward_optimal = refl
pub return_optimal : optimal_legs return_leg submitted_table submitted_source submitted_choices ≡ true
return_optimal = refl
` + rankBinding + conclusion
	return proposal{info, claim, link, analysisDeps["forwarding"]}
}
