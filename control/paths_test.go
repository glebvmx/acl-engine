// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func routeDocs(t *testing.T, name string) documents {
	return docsFor(t, "routing", "current", "route-candidate", "route-operator", "route-"+name, "query-"+name)
}
func pinRoute(t *testing.T, d documents, m object) {
	d["routes"] = encodeTest(t, m)
	q := document(d["query"]).(object)
	q["route_sha256"] = digest(d["routes"])
	d["query"] = encodeTest(t, q)
}
func TestRouteSelection(t *testing.T) {
	for i, k := range []string{"primary", "backup", "fallback"} {
		r := modelCase(t, "routing", routeDocs(t, k), failed(i == 2)).report
		if len(r["skipped_down"].([]int)) != i || r["paths"].([]object)[0]["oif"] != "name:"+[]string{"tun0", "tun1", "wan0"}[i] {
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
func TestRouteValidation(t *testing.T) {
	for _, k := range []string{"stale", "duplicate", "complete", "links", "routes", "unknown", "generation", "tie"} {
		d := routeDocs(t, "primary")
		m := document(d["routes"]).(object)
		rows := array(m["routes"])
		switch k {
		case "duplicate":
			m["routes"] = append(rows, rows[0])
		case "tie":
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
