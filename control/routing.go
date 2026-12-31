// SPDX-License-Identifier: Apache-2.0

package control

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const routeImports = profileImports + `from Prim.Native.Nat use ℕ
from Rattle.check_acl.crate.proofs.Routing use
  Ingress, Route, ranked, lookup, picked, at_position, source_best, occurs, active_outputs, Preserves, certify_path, reject_path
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

// Keep source order for the independent binding. Ranking the projection
// changes list positions, but never changes a route's original index.
func sourceRoutes(v inventory, raw []byte) routeTable {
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
	return routeTable{table, up, kind, generation}
}

func (table routeTable) ranked() routeTable {
	table.rows = slices.Clone(table.rows)
	slices.SortStableFunc(table.rows, func(a, b route) int {
		if a.net.Bits() != b.net.Bits() {
			return b.net.Bits() - a.net.Bits()
		}
		return a.metric - b.metric
	})
	return table
}

func parseRoutes(v inventory, raw []byte) routeTable {
	return sourceRoutes(v, raw).ranked()
}

const rankImports = `from native.Bool use eqb, leb, ltb
from std.Bool use cond
`

// Reconstruct the entire ranked table from the declared rows in AnTT.
// Insert each earlier row before ties in the already ranked suffix so
// that equal lengths and metrics retain source order, even across families.
const rankBinding = `abbrev insert_route : Route → List Route → List Route
insert_route r [] = r ∷ []
insert_route r (s ∷ ss) =
  let first = cond (eqb r.length s.length) (leb r.metric s.metric) (ltb s.length r.length) in
  cond first (r ∷ s ∷ ss) (s ∷ insert_route r ss)
abbrev rank_routes : List Route → List Route
rank_routes [] = []
rank_routes (r ∷ rs) = insert_route r (rank_routes rs)
pub ranked_complete : submitted_table ≡ rank_routes declared_rows
ranked_complete = refl
`

// Both normalized tables use sourceRoutes, which removes down next hops.
// Re-read the validated snapshot in file order and let AnTT filter each
// original via list before comparing all source rows, including unused ones.
func bindRouteOutputs(v inventory, raw []byte, source string) string {
	doc := document(raw).(object)
	links := doc["links"].(object)
	var up []int // Local delivery (0) is an output only.
	for _, name := range v.links {
		if links[name].(object)["up"] == true {
			up = append(up, v.id("name:"+name))
		}
	}
	var rows []string
	for i, item := range array(doc["routes"]) {
		r := item.(object)
		net := prefix(str(r["prefix"]))
		var via []int
		if r["via"] == "local" {
			via = []int{0}
		} else {
			for _, name := range array(r["via"]) {
				via = append(via, v.id("name:"+str(name)))
			}
		}
		rows = append(rows, format("record { source_index = %d; family = %d; network = %s; length = %d; metric = %d; outputs = active_outputs (0 ∷ active_links) (%s) }",
			i, family(net.Addr()), addrNumber(net.Addr()), net.Bits(), integer(r["metric"], 0, 1<<32-1), intsTerm(via)))
	}
	return format("abbrev active_links : List ℕ\nactive_links = %s\nabbrev declared_rows : List Route\ndeclared_rows = %s\npub outputs_complete : %s ≡ declared_rows\noutputs_complete = refl\n", intsTerm(up), list(rows), source)
}

func (r route) term() string {
	return format("record { source_index = %d; family = %d; network = %s; length = %d; metric = %d; outputs = %s }",
		r.index, family(r.net.Addr()), addrNumber(r.net.Addr()), r.net.Bits(), r.metric, intsTerm(r.outputs))
}

func (table routeTable) term() string {
	var terms []string
	for _, r := range table.rows {
		terms = append(terms, r.term())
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

func routeQuery(v inventory, d documents, generation int) flow {
	query := fields(document(d["query"]), "route_sha256 generation packet")
	require(query["route_sha256"] == digest(d["routes"]) && integer(query["generation"], 1, 1<<63-1) == generation, "stale route evidence")
	row := fields(query["packet"], "iif src dst protocol sport dport")
	row["oif"] = "absent"
	row["expected"] = "accept"
	return parseFlow(v, row)
}

// A policy-equivalent packet can have the same winning route. Compare
// the normalized ingress against the validated query without parseFlow.
func bindRouteQuery(v inventory, raw []byte) string {
	q := document(raw).(object)["packet"].(object)
	src, dst := parseAddr(q["src"]), parseAddr(q["dst"])
	var out strings.Builder
	check := func(name, field string, value any) {
		out.WriteString(format("pub route_%s : submitted_flow.%s ≡ %v\nroute_%s = refl\n", name, field, value, name))
	}
	check("input", "input", v.id(str(q["iif"])))
	check("family", "header.family", family(src))
	check("fragment", "header.fragment", false)
	check("src", "header.packet.src", addrNumber(src))
	check("dst", "header.packet.dst", addrNumber(dst))
	check("protocol", "header.packet.protocol", stackNumbers[str(q["protocol"])])
	check("sport", "header.packet.sport", integer(q["sport"], 0, 65535))
	check("dport", "header.packet.dport", integer(q["dport"], 0, 65535))
	return out.String()
}

func routingModel(d documents, name string, v inventory, g groups, table routeTable, f flow) string {
	out := modelPrefix(g, v, name)
	out += format("abbrev pub %s_table : List Route\n%s_table = %s\nabbrev pub %s_flow : Ingress\n%s_flow = record { input = %d; header = %s }\n", name, name, table.term(), name, name, f.i, f.header())
	return out + modelHashes(d, name, "candidate", "current", "operator", "query", "routes")
}

func routeProposal(d documents) proposal {
	v, pol := networkPolicies(d, false)
	g := pol[0]
	table := parseRoutes(v, d["routes"])
	generation, kind := table.generation, table.kind
	f := routeQuery(v, d, generation)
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
	proof := routeImports + routingModel(d, "policy", v, g, table, f)
	proof += format("pub selected_path : lookup policy_flow policy_table ≡ %s\nselected_path = refl\npub order : ranked policy_flow policy_table ≡ true\norder = refl\n", intsTerm(selected.outputs))
	proof += format("pub selected_route : picked policy_flow policy_table ≡ %s ∷ []\nselected_route = refl\n", selected.term())
	symbols := "approved"
	if bad != nil {
		proof += bad.refute("policy", false) + format("pub sides : context ≡ pair policy_flow.input %d\nsides = refl\n", v.id(str(violating))) + `pub point : witness ≡ policy_flow.header
point = refl
pub on_route : occurs context.outgoing (lookup policy_flow policy_table) ≡ true
on_route = refl
pub denied : Preserves policy policy_flow policy_table → ⊥
denied = reject_path policy policy_flow policy_table context.outgoing on_route refl
`
		symbols = "denied, witness, context"
	} else {
		proof += "pub approved : Preserves policy policy_flow policy_table\napproved = certify_path policy policy_flow policy_table refl order refl\n"
	}
	// Re-read the original packet and table. Bind the winning ranked row
	// to its position before sorting, not just to a matching list of outputs.
	inv, views := networkPolicies(d, false)
	source := sourceRoutes(inv, d["routes"])
	submitted := routeQuery(inv, d, source.generation)
	link := routeImports + rankImports + "from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, policy_table, policy_flow, policy_hashes, " + symbols + "\n"
	link += routingModel(d, "submitted", inv, views[0], source.ranked(), submitted)
	link += equalities("submitted", "policy", "", "_links", "_zones", "_table", "_flow", "_hashes")
	link += format("abbrev source_rows : List Route\nsource_rows = %s\npub original_row : picked submitted_flow submitted_table ≡ at_position %d source_rows\noriginal_row = refl\n", source.term(), selected.index)
	link += "pub source_optimal : source_best submitted_flow (picked submitted_flow submitted_table) source_rows ≡ true\nsource_optimal = refl\n"
	link += bindPolicyInputs(inv, d, false)
	link += bindRouteOutputs(inv, d["routes"], "source_rows")
	link += bindRouteQuery(inv, d["query"])
	link += "pub ingress_up : occurs submitted_flow.input active_links ≡ true\ningress_up = refl\n"
	link += rankBinding
	link += modelConclusion(bad, "Preserves submitted submitted_flow submitted_table")
	result := object{"schema": "routing/v1", "status": failed(bad != nil), "violations": badDetails(bad), "generation": generation, "skipped_down": skipped, "route_index": selected.index, "prefix": selected.net.String(), "metric": selected.metric, "ingress": v.label(f.i), "paths": paths, "violating_output": violating}
	return proposal{result, proof, link, analysisDeps["routing"]}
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
