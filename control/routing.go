// SPDX-License-Identifier: Apache-2.0

package control

import (
	"net/netip"
	"slices"
	"strconv"
)

const routeImports = profileImports + `from Rattle.check_acl.crate.proofs.Routing use
  Ingress, Route, ranked, lookup, Preserves, certify_path, reject_path
`

type route struct {
	net           netip.Prefix
	metric, index int
	outputs       []int
}

func intsTerm(values []int) string {
	var s []string
	for _, v := range values {
		s = append(s, strconv.Itoa(v))
	}
	return list(s)
}

type routeTable struct {
	rows       []route
	up         map[int]bool
	kind       map[int]string
	generation int
}

func parseRoutes(v inventory, raw []byte) routeTable {
	doc := fields(document(raw), "complete generation links routes")
	require(doc["complete"] == true, "incomplete route snapshot")
	generation := integer(doc["generation"], 1, 1<<63-1)
	links, ok := doc["links"].(object)
	require(ok && len(links) == len(v.links), "invalid links")
	up := map[int]bool{}
	kind := map[int]string{0: "local"}
	for i, k := range v.links {
		l := fields(links[k], "kind up")
		pick(l["kind"], "lan", "wan", "tunnel")
		kind[i+2] = str(l["kind"])
		up[i+2], ok = l["up"].(bool)
		require(ok, "invalid link state")
	}
	rows := array(doc["routes"])
	require(len(rows) <= 128, "route limit")
	table := []route{}
	for index, row := range rows {
		r := fields(row, "prefix metric via")
		prefix := prefix(str(r["prefix"]))
		require(prefix == prefix.Masked(), "noncanonical route prefix")
		metric := integer(r["metric"], 0, 1<<32-1)
		for _, other := range table {
			require(other.net != prefix || other.metric != metric, "unresolved equal-rank routes")
		}
		var outputs []int
		if r["via"] == "local" {
			require(prefix.IsSingleIP() && metric == 0, "invalid local route")
			outputs = []int{0}
		} else {
			via := array(r["via"])
			require(len(via) > 0, "empty next hops")
			seen := map[int]bool{}
			for _, name := range via {
				id := v.id("name:" + str(name))
				require(!seen[id], "duplicate next hop")
				seen[id] = true
				if up[id] {
					outputs = append(outputs, id)
				}
			}
		}
		table = append(table, route{prefix, metric, index, outputs})
	}
	slices.SortStableFunc(table, func(a, b route) int {
		if a.net.Bits() != b.net.Bits() {
			return b.net.Bits() - a.net.Bits()
		}
		return a.metric - b.metric
	})
	return routeTable{table, up, kind, generation}
}

func (table routeTable) term() string {
	var terms []string
	for _, r := range table.rows {
		terms = append(terms, format("record { family = %d; network = %s; length = %d; metric = %d; outputs = %s }", family(r.net.Addr()), addrNumber(r.net.Addr()), r.net.Bits(), r.metric, intsTerm(r.outputs)))
	}
	return list(terms)
}

func (table routeTable) lookup(f flow) (route, []int) {
	require(f.i >= 2 && table.up[f.i], "inactive ingress")
	skipped := []int{}
	for _, r := range table.rows {
		if r.net.Contains(asAddr(f.f, f.point[1])) {
			if len(r.outputs) > 0 {
				return r, skipped
			}
			skipped = append(skipped, r.index)
		}
	}
	panic(invalidDocument("no usable route"))
}

func routeProposal(d documents) proposal {
	v, pol := networkPolicies(d, false)
	g := pol[0]
	table := parseRoutes(v, d["routes"])
	generation, kind := table.generation, table.kind
	query := fields(document(d["query"]), "route_sha256 generation packet")
	require(query["route_sha256"] == digest(d["routes"]) && integer(query["generation"], 1, 1<<63-1) == generation, "stale route evidence")
	row := fields(query["packet"], "iif src dst protocol sport dport")
	row["oif"] = "absent"
	row["expected"] = "accept"
	f := parseFlow(v, row)
	selected, skipped := table.lookup(f)
	paths := []object{}
	var violating any
	var bad *forest
	for _, o := range selected.outputs {
		paths = append(paths, object{"oif": v.label(o), "kind": kind[o]})
		f.o = o
		if hit := auditPoint(v, g, f); bad == nil && hit != nil {
			bad = hit
			violating = v.label(o)
		}
	}
	model := func(name string) string {
		inv, views := networkPolicies(d, false)
		out := modelPrefix(views[0], inv, name)
		out += format("abbrev pub %s_table : List Route\n%s_table = %s\nabbrev pub %s_flow : Ingress\n%s_flow = record { input = %d; header = %s }\n", name, name, table.term(), name, name, f.i, f.header())
		return out + modelHashes(d, name, "candidate", "current", "operator", "query", "routes")
	}
	proof := routeImports + model("policy") + format("pub selected_path : lookup policy_flow policy_table ≡ %s\nselected_path = refl\npub order : ranked policy_flow policy_table ≡ true\norder = refl\n", intsTerm(selected.outputs))
	symbols := "approved"
	if bad != nil {
		proof += bad.refute("policy", false) + format("pub sides : context ≡ pair policy_flow.input %d\nsides = refl\n", bad.sample.o) + `pub point : witness ≡ policy_flow.header
point = refl
pub denied : Preserves policy policy_flow policy_table → ⊥
denied = reject_path policy policy_flow policy_table refl
`
		symbols = "denied, witness, context"
	} else {
		proof += "pub approved : Preserves policy policy_flow policy_table\napproved = certify_path policy policy_flow policy_table refl order refl\n"
	}
	link := routeImports + "from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, policy_table, policy_flow, policy_hashes, " + symbols + "\n" + model("submitted") + equalities("submitted", "policy", "", "_links", "_zones", "_table", "_flow", "_hashes")
	link += modelConclusion(bad, "Preserves submitted submitted_flow submitted_table")
	result := object{"schema": "routing/v1", "status": failed(bad != nil), "violations": badDetails(bad), "generation": generation, "skipped_down": skipped, "route_index": selected.index, "prefix": selected.net.String(), "metric": selected.metric, "ingress": v.label(f.i), "paths": paths, "violating_output": violating}
	return proposal{result, proof, link, []string{"Network", "Interfaces", "Profile", "Routing"}}
}
func modelPrefix(g groups, v inventory, name string) string {
	return g.policy(v, name) + format("pub valid_%s : valid %s ≡ true\nvalid_%s = refl\n", name, name, name)
}
func modelHashes(d documents, name string, keys ...string) string {
	return format("abbrev pub %s_hashes : List String\n%s_hashes = %s\n", name, name, d.hashList(keys...))
}
func auditPoint(v inventory, g groups, f flow) *forest {
	w := g.lookup(v, f)
	bad := violations(w)
	if len(bad) == 0 {
		return nil
	}
	return &forest{v: v, sample: f, wins: w, bad: bad}
}
func badDetails(p *forest) object {
	if p != nil {
		return p.violations()
	}
	return object{}
}
func modelConclusion(bad *forest, goal string) string {
	if bad != nil {
		return bad.refute("submitted", true) + "pub refused : " + goal + " → ⊥\nrefused = denied\n"
	}
	return "pub accepted : " + goal + "\naccepted = approved\n"
}
