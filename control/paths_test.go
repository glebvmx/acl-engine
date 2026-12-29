// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func routeDocs(t *testing.T, name string) documents {
	return docsFor(t, "routing", "current", "route-candidate", "route-operator", "route-"+name, "query-"+name)
}
func pinRoute(t *testing.T, d documents, m object) {
	d["routes"] = encodeTest(t, m)
	q := document(d["query"]).(object)
	q["route_sha256"] = digest(d["routes"])
	d["query"] = encodeTest(t, q)
}

func TestRouteWitness(t *testing.T) {
	// Both tunnels violate isolation, but only tun0 is selected. The two
	// modules must reject a consistent substitution of the off-path tun1.
	d := routeDocs(t, "primary")
	operator := document(d["operator"]).(object)
	delete(array(operator["forbidden"])[0].(object), "oif")
	d["operator"] = encodeTest(t, operator)
	p := modelCase(t, "routing", d, "FAIL")
	paths := p.report["paths"].([]object)
	if len(paths) != 1 || paths[0]["oif"] != "name:tun0" || p.report["violating_output"] != "name:tun0" {
		t.Fatal(p.report)
	}
	claim := strings.Replace(p.claim, "context = pair 2 3\n", "context = pair 2 4\n", 1)
	claim = strings.Replace(claim, "pair policy_flow.input 3\n", "pair policy_flow.input 4\n", 1)
	link := strings.Replace(p.binding, "context ≡ pair 2 3\n", "context ≡ pair 2 4\n", 1)
	if !strings.Contains(claim, "context = pair 2 4\n") || !strings.Contains(claim, "pair policy_flow.input 4\n") || link == p.binding {
		t.Fatal("incomplete off-path substitution")
	}
	rejectProof(t, p, claim, link)
}

func TestRouteOrigin(t *testing.T) {
	d := routeDocs(t, "primary")
	m := document(d["routes"]).(object)
	rows := array(m["routes"])
	// The two matching routes use the same egress, but differ in metric.
	rows[1].(object)["via"] = []string{"tun0"}
	for _, index := range []int{2, 1} {
		pinRoute(t, d, m)
		p := modelCase(t, "routing", d, "PASS")
		if p.report["route_index"] != index || p.report["metric"] != 10 || p.report["prefix"] != "203.0.113.0/24" {
			t.Fatal(p.report)
		}
		good := format("at_position %d source_rows", index)
		stale := format("at_position %d source_rows", 3-index)
		rejectProof(t, p, p.claim, strings.Replace(p.binding, good, stale, 1))
		rows[1], rows[2] = rows[2], rows[1]
	}
}

func TestRouteSelection(t *testing.T) {
	for _, tc := range []struct {
		name, status, output      string
		generation, index, metric int
		unavailable               []int
	}{
		{"primary", "PASS", "name:tun0", 1, 2, 10, nil},
		{"backup", "PASS", "name:tun1", 2, 1, 20, []int{2}},
		{"fallback", "FAIL", "name:wan0", 3, 0, 1, []int{2, 1}},
	} {
		r := modelCase(t, "routing", routeDocs(t, tc.name), tc.status).report
		if !slices.Equal(r["skipped_down"].([]int), tc.unavailable) || r["paths"].([]object)[0]["oif"] != tc.output ||
			r["generation"] != tc.generation || r["route_index"] != tc.index || r["metric"] != tc.metric {
			t.Fatal(r)
		}
	}
	d := routeDocs(t, "primary")
	m := document(d["routes"]).(object)
	r := array(m["routes"])[2].(object)
	r["via"] = []string{"tun0", "tun1"}
	pinRoute(t, d, m)
	p := modelCase(t, "routing", d, "PASS")
	mutate(t, p, "lookup policy_flow policy_table ≡ 3 ∷ 4 ∷ []", "lookup policy_flow policy_table ≡ 3 ∷ []")
	r["via"] = []string{"tun0", "tun1", "wan0"}
	pinRoute(t, d, m)
	if modelCase(t, "routing", d, "FAIL").report["violating_output"] != "name:wan0" {
		t.Fatal("multipath")
	}
	d = routeDocs(t, "primary")
	q := document(d["query"]).(object)
	header := q["packet"].(object)
	header["dst"] = "192.0.2.1"
	d["query"] = encodeTest(t, q)
	if modelCase(t, "routing", d, "PASS").report["paths"].([]object)[0]["kind"] != "local" {
		t.Fatal("local")
	}
	header["src"] = "2001:db8::1"
	header["dst"] = "2001:db8::2"
	d["query"] = encodeTest(t, q)
	m = document(d["routes"]).(object)
	m["routes"] = append(array(m["routes"]), object{"prefix": "::/0", "metric": 5, "via": []string{"tun1"}})
	pinRoute(t, d, m)
	if modelCase(t, "routing", d, "PASS").report["paths"].([]object)[0]["oif"] != "name:tun1" {
		t.Fatal("IPv6")
	}
}
func ipv6RouteDocs(t *testing.T, mode string) documents {
	t.Helper()
	d := routeDocs(t, "primary")
	prefixes := strings.NewReplacer("192.0.2.0/24", lan6+"/64", "203.0.113.0/24", wan6+"/64")
	for _, k := range []string{"candidate", "operator"} {
		d[k] = []byte(prefixes.Replace(string(d[k])))
	}
	m := document(d["routes"]).(object)
	hops := []string{"tun1"}
	generation := 1
	switch mode {
	case "primary":
	case "fallback":
		generation = 2
		m["links"].(object)["tun1"].(object)["up"] = false
	case "multipath":
		generation = 3
		hops = append(hops, "wan0")
	default:
		t.Fatal(mode)
	}
	m["generation"] = generation
	m["routes"] = []object{
		{"prefix": "::/0", "metric": 1, "via": []string{"wan0"}},
		{"prefix": wan6 + "/64", "metric": 5, "via": hops},
	}
	q := document(d["query"]).(object)
	q["generation"] = generation
	h := q["packet"].(object)
	h["src"], h["dst"] = lan6+"2", wan6+"20"
	d["query"] = encodeTest(t, q)
	pinRoute(t, d, m)
	return d
}

func TestIPv6RoutePolicy(t *testing.T) {
	for _, tc := range []struct {
		mode, status, prefix      string
		generation, index, metric int
		down                      []int
		outputs                   []string
	}{
		{"primary", "PASS", wan6 + "/64", 1, 1, 5, nil, []string{"name:tun1"}},
		{"fallback", "FAIL", "::/0", 2, 0, 1, []int{1}, []string{"name:wan0"}},
		{"multipath", "FAIL", wan6 + "/64", 3, 1, 5, nil, []string{"name:tun1", "name:wan0"}},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			d := ipv6RouteDocs(t, tc.mode)
			p := modelCase(t, "routing", d, tc.status)
			r := p.report
			var outputs []string
			for _, path := range r["paths"].([]object) {
				outputs = append(outputs, str(path["oif"]))
			}
			if !slices.Equal(outputs, tc.outputs) || !slices.Equal(r["skipped_down"].([]int), tc.down) ||
				r["generation"] != tc.generation || r["route_index"] != tc.index || r["metric"] != tc.metric || r["prefix"] != tc.prefix {
				t.Fatal(r)
			}
			if tc.status == "PASS" {
				if r["violating_output"] != nil || r["paths"].([]object)[0]["kind"] != "tunnel" {
					t.Fatal(r)
				}
				// A default denial cannot satisfy this control. Only the
				// matching exception authorizes the new IPv6 permit.
				unapproved := ipv6RouteDocs(t, tc.mode)
				op := document(unapproved["operator"]).(object)
				op["exceptions"] = []object{}
				unapproved["operator"] = encodeTest(t, op)
				bad := modelCase(t, "routing", unapproved, "FAIL").report
				if bad["violating_output"] != "name:tun1" || bad["violations"].(object)["unauthorized"] == nil {
					t.Fatal(bad)
				}
			} else {
				w := r["violations"].(object)["isolation_violation"].(object)
				if r["violating_output"] != "name:wan0" || w["family"] != 6 || w["iif"] != "name:lan0" || w["oif"] != "name:wan0" ||
					w["src"] != lan6+"2" || w["dst"] != wan6+"20" || w["protocol"] != "udp" || w["sport"] != uint64(43000) || w["dport"] != uint64(42000) {
					t.Fatal(r)
				}
				if tc.mode == "multipath" {
					// Substitute the other selected member in both documents.
					claim := strings.Replace(p.claim, "context = pair 2 5\n", "context = pair 2 4\n", 1)
					claim = strings.Replace(claim, "pair policy_flow.input 5\n", "pair policy_flow.input 4\n", 1)
					link := strings.Replace(p.binding, "context ≡ pair 2 5\n", "context ≡ pair 2 4\n", 1)
					if !strings.Contains(claim, "context = pair 2 4\n") || !strings.Contains(claim, "pair policy_flow.input 4\n") || link == p.binding {
						t.Fatal("incomplete substitution")
					}
					rejectProof(t, p, claim, link)
				}
			}
			q := document(d["query"]).(object)
			q["generation"] = tc.generation + 1
			d["query"] = encodeTest(t, q)
			if stale, err := generate(context.Background(), "routing", d, DefaultBudget); err == nil || err.Error() != "stale route evidence" || stale.report != nil {
				t.Fatal("expected stale generation refusal", err)
			}
		})
	}
}

func TestRouteValidation(t *testing.T) {
	for _, k := range []string{"stale", "duplicate", "complete", "links", "routes", "unknown", "generation", "tie", "duplicate-hop"} {
		d := routeDocs(t, "primary")
		m := document(d["routes"]).(object)
		rows := array(m["routes"])
		switch k {
		case "duplicate":
			m["routes"] = append(rows, rows[0])
		case "tie":
			rows[1].(object)["metric"] = rows[2].(object)["metric"]
		case "duplicate-hop":
			rows[1].(object)["via"] = []string{"tun1", "tun1"}
		case "unknown":
			rows[1].(object)["via"] = []string{"vpn"}
		case "generation":
			m[k] = 2
		case "routes":
			m[k] = []any{}
		default:
			delete(m, k)
		}
		pinRoute(t, d, m)
		if k == "stale" {
			d["routes"] = append(d["routes"], ' ')
		}
		rejectModel(t, "routing", d, DefaultBudget)
	}
}
func natDocs(t *testing.T, k string) documents {
	return docsFor(t, "translation", "current", "nat-"+k, "nat-operator", "nat-bindings")
}

// Limit the fixture to one allocation. The isolation rule applies to the
// restored reply, not to the server's response before inverse translation.
func natReplyDocs(t *testing.T) documents {
	t.Helper()
	d := natDocs(t, "approved")
	bindings := document(d["bindings"]).(object)
	first := array(bindings["flows"])[0].(object)
	first["targets"] = array(first["targets"])[:1]
	bindings["flows"] = []object{first}
	d["bindings"] = encodeTest(t, bindings)
	reverse := object{
		"action": "permit", "protocol": "udp", "direction": "forward", "iif": "name:wan0", "oif": "name:lan0",
		"src": "192.0.2.1/32", "dst": lanIP + "/32", "sport": []int{42001, 42001}, "dport": []int{42000, 42000},
	}
	op := document(d["operator"]).(object)
	op["forbidden"] = append(array(op["forbidden"]), reverse)
	d["operator"] = encodeTest(t, op)
	reverse["action"] = "deny"
	d["candidate"] = encodeTest(t, append([]any{reverse}, array(document(d["candidate"]))...))
	return d
}

func TestNATReplyFilter(t *testing.T) {
	d := natReplyDocs(t)
	if r := modelCase(t, "translation", d, "PASS").report; r["choice_count"] != 1 {
		t.Fatal(r)
	}
	d["candidate"] = encodeTest(t, array(document(d["candidate"]))[1:])
	r := modelCase(t, "translation", d, "FAIL").report
	w := r["violations"].(object)["isolation_violation"].(object)
	if r["choice"] != 0 || r["reply"] != true || w["iif"] != "name:wan0" || w["oif"] != "name:lan0" ||
		w["src"] != "192.0.2.1" || w["dst"] != lanIP || w["sport"] != uint64(42001) || w["dport"] != uint64(42000) {
		t.Fatal(r)
	}
}

func TestNATChoices(t *testing.T) {
	d := natDocs(t, "approved")
	p := modelCase(t, "translation", d, "PASS")
	if p.report["choice_count"] != 5 {
		t.Fatal(p.report)
	}
	mutate(t, p, "policy_binding_1 ∷ ", "")
	mutate(t, p, "reply policy_binding_0 ≡", "translated policy_binding_0 ≡")
	mutate(t, p, "is_dnat policy_binding_0.kind ≡ true", "is_dnat policy_binding_0.kind ≡ false")
	r := modelCase(t, "translation", natDocs(t, "rejected"), "FAIL").report
	if r["choice"] != 1 || r["dnat"] != true || r["reply"] != false || r["translated"].(object)["dport"] != uint64(42001) || r["violations"].(object)["isolation_violation"] == nil {
		t.Fatal(r)
	}
	op := document(d["operator"]).(object)
	ex := array(op["exceptions"])[0].(object)
	cloned := document(encodeTest(t, ex)).(object)
	cloned["src"] = "192.0.2.1/32"
	cloned["dst"] = "192.0.2.2/32"
	op["forbidden"] = []object{cloned}
	d["operator"] = encodeTest(t, op)
	r = modelCase(t, "translation", d, "FAIL").report
	if r["reply"] != true || r["violations"].(object)["isolation_violation"].(object)["iif"] != "name:wan0" {
		t.Fatal(r)
	}
	// Only the second allocation returns on wan1. A synthesized symmetric
	// path would miss this reply-only isolation violation.
	op["interfaces"].(object)["wan1"] = "WAN"
	cloned["iif"] = "name:wan1"
	d["operator"] = encodeTest(t, op)
	bindings := document(d["bindings"]).(object)
	row := array(bindings["flows"])[0].(object)
	target := array(row["targets"])[1].(object)
	target["return_path"] = object{"iif": "wan1", "oif": "lan0"}
	d["bindings"] = encodeTest(t, bindings)
	p = modelCase(t, "translation", d, "FAIL")
	r = p.report
	if r["choice"] != 1 || r["reply"] != true || r["violations"].(object)["isolation_violation"].(object)["iif"] != "name:wan1" {
		t.Fatal(r)
	}
	mutate(t, p, "return_path = pair 4 2", "return_path = pair 3 2")
}
func TestNATValidation(t *testing.T) {
	d := natDocs(t, "approved")
	base := d["bindings"]
	for _, k := range []string{"exhaustive", "addresses", "flows", "targets", "kind", "dport", "unexpected", "identity", "collision", "redirect_path", "partial_path", "null_path", "snat_target"} {
		m := document(base).(object)
		f := array(m["flows"])[0].(object)
		switch k {
		case "redirect_path":
			redirect := array(m["flows"])[3].(object)
			array(redirect["targets"])[0].(object)["return_path"] = object{"iif": "wan0", "oif": "lan0"}
		case "partial_path":
			array(f["targets"])[0].(object)["return_path"] = object{"iif": "wan0"}
		case "null_path":
			array(f["targets"])[0].(object)["return_path"] = nil
		case "snat_target":
			snat := array(m["flows"])[1].(object)
			snat["oif"] = nil
			array(snat["targets"])[0].(object)["oif"] = "wan0"
		case "exhaustive":
			m[k] = false
		case "addresses":
			m[k] = object{}
		case "flows":
			m[k] = []any{}
		case "targets":
			f[k] = []any{}
		case "kind":
			f[k] = "twice"
		case "identity":
			f["targets"] = []object{{"address": "192.0.2.1", "port": 42001}}
		case "collision":
			f["targets"] = append(array(f["targets"]), array(f["targets"])[0])
		default:
			f[k] = true
		}
		d["bindings"] = encodeTest(t, m)
		rejectModel(t, "translation", d, DefaultBudget)
	}
}
