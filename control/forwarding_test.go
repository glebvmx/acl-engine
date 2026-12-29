// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"strings"
	"testing"
)

func forwardDocs(t *testing.T, candidate string) documents {
	return docsFor(t, "forwarding", "tracking-current", "tracking-"+candidate, "tracking-operator",
		"forward-bindings", "forward-routes", "forward-pin")
}

func pinForwarding(t *testing.T, d documents, bindings, table object) {
	d["bindings"], d["routes"] = encodeTest(t, bindings), encodeTest(t, table)
	pin := document(d["pin"]).(object)
	pin["route_sha256"], pin["bindings_sha256"] = digest(d["routes"]), digest(d["bindings"])
	d["pin"] = encodeTest(t, pin)
}

// The two DNAT destinations use different networks. Replies from both
// servers enter on wan0 and leave on lan1, independent of the original leg.
func splitForwarding(t *testing.T) documents {
	d := forwardDocs(t, "approved")
	bindings := document(d["bindings"]).(object)
	table := document(d["routes"]).(object)
	op := document(d["operator"]).(object)
	for name, kind := range map[string]string{"lan1": "lan", "wan1": "wan"} {
		op["interfaces"].(object)[name] = strings.ToUpper(kind)
		table["links"].(object)[name] = object{"kind": kind, "up": true}
	}
	routes := array(table["routes"])
	routes[2].(object)["prefix"] = "192.0.2.2/32"
	routes[2].(object)["via"] = []string{"lan1"}
	table["routes"] = append(routes, object{"prefix": "203.0.113.0/24", "metric": 0, "via": []string{"wan1"}})
	row := array(bindings["flows"])[0].(object)
	row["oif"] = nil
	row["targets"] = []object{
		{"address": wanIP, "port": 42000, "oif": "wan0", "return_path": object{"iif": "wan0", "oif": "lan1"}},
		{"address": "203.0.113.2", "port": 42001, "oif": "wan1", "return_path": object{"iif": "wan0", "oif": "lan1"}},
	}
	bindings["flows"] = []object{row}
	pinForwarding(t, d, bindings, table)
	for _, key := range []string{"current", "candidate", "management"} {
		doc := op["management"].(object)
		if key != "management" {
			doc = document(d[key]).(object)
		}
		for _, view := range []string{"new", "established_original"} {
			for _, entry := range array(doc[view]) {
				r := entry.(object)
				r["oif"], r["dst"] = "zone:WAN", "0.0.0.0/0"
			}
		}
		rule := array(doc["established_reply"])[0].(object)
		rule["oif"], rule["src"] = "name:lan1", "0.0.0.0/0"
		if key == "management" {
			rule["iif"] = "*"
		} else {
			d[key] = encodeTest(t, doc)
		}
	}
	d["operator"] = encodeTest(t, op)
	return d
}

func denySecondReply(t *testing.T, d documents) {
	t.Helper()
	candidate := document(d["candidate"]).(object)
	array(candidate["established_reply"])[0].(object)["src"] = wanIP + "/32"
	d["candidate"] = encodeTest(t, candidate)
}

func TestForwarding(t *testing.T) {
	d := forwardDocs(t, "approved")
	p := modelCase(t, "forwarding", d, "PASS")
	rows := p.report["paths"].([]object)
	if len(rows) != 4 || rows[0]["forward"].(object)["dst"] != wanIP ||
		rows[0]["reply"].(object)["src"] != wanIP || rows[2]["forward"].(object)["src"] != lanIP ||
		rows[2]["reply"].(object)["dst"] != lanIP || rows[3]["kind"] != "masquerade" {
		t.Fatal(rows)
	}
	mutate(t, p, "snapshot_choice_1 ∷ ", "")
	mutate(t, p, "original_leg snapshot_choice_0", "return_leg snapshot_choice_0")
	mutate(t, p, "at_position 3 snapshot_source", "at_position 2 snapshot_source")
	mutate(t, p, "at_position 2 snapshot_source", "at_position 3 snapshot_source")
	// Keep the two tables identical so only the route obligation can fail.
	rejectProof(t, p, strings.ReplaceAll(p.claim, "outputs = 3 ∷ []", "outputs = 2 ∷ []"),
		strings.ReplaceAll(p.binding, "outputs = 3 ∷ []", "outputs = 2 ∷ []"))
	r := modelCase(t, "forwarding", forwardDocs(t, "rejected"), "FAIL").report
	if r["choice"] != 0 || r["view"] != "established_reply" || r["violations"].(object)["missing_management"] == nil {
		t.Fatal(r)
	}
	// Only choice 2 has reply destination port 42001 at FORWARD.
	// Both earlier DNAT choices and the final masquerade choice remain safe.
	candidate := document(d["candidate"]).(object)
	array(candidate["established_reply"])[0].(object)["dport"] = []int{42000, 42000}
	d["candidate"] = encodeTest(t, candidate)
	r = modelCase(t, "forwarding", d, "FAIL").report
	if r["choice"] != 2 || r["view"] != "established_reply" || r["violations"].(object)["missing_management"] == nil {
		t.Fatal(r)
	}
	for _, view := range []string{"new", "established_original"} {
		d := forwardDocs(t, "current")
		before := document(d["current"]).(object)
		before[view] = []any{}
		d["current"] = encodeTest(t, before)
		r := modelCase(t, "forwarding", d, "FAIL").report
		if r["view"] != view || r["violations"].(object)["unauthorized"] == nil {
			t.Fatal(r)
		}
	}
	d = splitForwarding(t)
	p = modelCase(t, "forwarding", d, "PASS")
	rows = p.report["paths"].([]object)
	if len(rows) != 2 || rows[0]["oif"] != "name:wan0" || rows[1]["oif"] != "name:wan1" ||
		rows[1]["reply_iif"] != "name:wan0" || rows[1]["reply_oif"] != "name:lan1" ||
		rows[1]["route_index"] != 4 || rows[1]["reply_route_index"] != 2 {
		t.Fatal(rows)
	}
	// Keep both copies equal. The first substitution violates routing,
	// the second loses the management permit on the declared return path.
	for from, to := range map[string]string{
		"path = pair 2 5":        "path = pair 2 4",
		"return_path = pair 4 3": "return_path = pair 5 3",
	} {
		rejectProof(t, p, strings.ReplaceAll(p.claim, from, to), strings.ReplaceAll(p.binding, from, to))
	}
	denySecondReply(t, d)
	r = modelCase(t, "forwarding", d, "FAIL").report
	w := r["violations"].(object)["missing_management"].(object)
	if r["choice"] != 1 || r["view"] != "established_reply" || w["iif"] != "name:wan0" || w["oif"] != "name:lan1" {
		t.Fatal(r)
	}
}

func TestForwardingLimits(t *testing.T) {
	for _, key := range []string{"bindings", "routes"} {
		d := forwardDocs(t, "approved")
		d[key] = append(d[key], ' ')
		rejectModel(t, "forwarding", d, DefaultBudget)
	}
	rejectModel(t, "forwarding", forwardDocs(t, "approved"), 1)
	for _, k := range []string{"mixed", "incomplete", "wrong_target", "wrong_return", "unknown", "down", "same"} {
		d := splitForwarding(t)
		bindings := document(d["bindings"]).(object)
		table := document(d["routes"]).(object)
		row := array(bindings["flows"])[0].(object)
		target := array(row["targets"])[1].(object)
		path := target["return_path"].(object)
		switch k {
		case "mixed":
			row["oif"] = "wan0"
		case "incomplete":
			delete(target, "oif")
		case "wrong_target":
			target["oif"] = "wan0"
		case "wrong_return":
			path["oif"] = "lan0"
		case "unknown":
			path["iif"] = "wan9"
		case "down":
			table["links"].(object)["wan1"].(object)["up"] = false
		case "same":
			path["iif"] = "lan1"
		}
		pinForwarding(t, d, bindings, table)
		rejectModel(t, "forwarding", d, DefaultBudget)
	}
	for _, k := range []string{"generation", "multipath", "wrong", "lost", "local", "redirect", "ingress", "reply"} {
		d := forwardDocs(t, "rejected")
		pin := document(d["pin"]).(object)
		table := document(d["routes"]).(object)
		routes := array(table["routes"])
		switch k {
		case "generation":
			pin["generation"] = 8
		case "multipath":
			routes[3].(object)["via"] = []string{"wan0", "lan0"}
		case "wrong":
			routes[3].(object)["via"] = []string{"lan0"}
		case "lost":
			table["routes"] = routes[:3]
		case "local":
			routes[3].(object)["prefix"] = "198.51.100.2/32"
			routes[3].(object)["via"] = "local"
		case "redirect":
			d["bindings"] = natDocs(t, "approved")["bindings"]
		case "ingress":
			table["links"].(object)["lan0"].(object)["up"] = false
		case "reply":
			routes[2].(object)["via"] = []string{"wan0"}
		}
		d["routes"] = encodeTest(t, table)
		pin["route_sha256"], pin["bindings_sha256"] = digest(d["routes"]), digest(d["bindings"])
		d["pin"] = encodeTest(t, pin)
		if _, err := generate(context.Background(), "forwarding", d, DefaultBudget); err == nil || strings.Contains(err.Error(), "stale") && k != "generation" {
			t.Fatal(k, err)
		}
	}
}

// Compare the original and reply tuples at FORWARD with actual traffic.
// The first DNAT allocation remains confirmed when the rule is removed.
func probeForwarding(t *testing.T, run command, lan, wan endpoint) {
	run([]byte(`table ip combined {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42000 udp dport 42001 dnat to 198.51.100.2:42000
 }
 chain post {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "wan0" ip daddr 198.51.100.2 udp sport 42001 udp dport 42000 snat to 198.51.100.1:42000
 }
 chain gate { type filter hook forward priority filter; policy drop; }
}`+"\n"), "nft", "-f", "-")
	for _, stage := range []string{"current", "approved", "rejected"} {
		d := forwardDocs(t, stage)
		v, views := networkPolicies(d, true)
		paths := mappings(v, d["bindings"])
		table := parseRoutes(v, d["routes"])
		batch := "flush chain ip combined gate\n"
		if stage == "approved" {
			batch += "flush chain ip combined pre\nflush chain ip combined post\n"
		}
		for j, state := range []string{"new ct direction original", "established ct direction original", "established ct direction reply"} {
			dir := `iifname "lan0" oifname "wan0" ip saddr 192.0.2.2 ip daddr 198.51.100.2 udp sport 42000-42001 udp dport 42000`
			if j == 2 {
				dir = `iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr 192.0.2.2 udp sport 42000 udp dport 42000-42001`
			}
			verdict := "accept"
			if j == 0 && stage != "current" || j == 2 && stage == "rejected" {
				verdict = "drop"
			}
			batch += format("add rule ip combined gate ct state %s %s counter %s comment %q\n", state, dir, verdict, trackingViews[j])
		}
		run([]byte(batch), "nft", "-f", "-")
		for _, c := range []choice{paths[0], paths[2]} {
			out, back := c.forwardLegs()
			for _, isReply := range []bool{false, true} {
				view, f := 1, out
				tx, rx := lan, wan
				send, receive := c.original.point, c.translated.point
				if stage == "current" {
					view = 0
				}
				if isReply {
					view, f = 2, back
					tx, rx = wan, lan
					send, receive = reverse(c.translated.point), c.restored.point
				}
				route, _ := table.lookup(f)
				if len(route.outputs) != 1 || route.outputs[0] != f.o {
					t.Fatal("unexpected route", route)
				}
				match := views[view].lookup(v, f)[1]
				want := packetSource(asAddr(4, receive[0]).String(), int(receive[2].Int64()), match != nil && match.allow)
				expected := counters(run)
				expected[trackingViews[view]]++
				tx(request{"send", int(send[2].Int64()), asAddr(4, send[1]).String(), int(send[3].Int64())})
				observe(t, run, stage+" "+c.kind+" "+trackingViews[view], rx(request{Op: "read", Port: int(receive[3].Int64())}), want, expected)
			}
		}
	}
}

// Exercise one allocation per fresh namespace so conntrack never reuses
// the previous target. Both replies enter on wan0 and leave via lan1.
func probeSplitPath(t *testing.T, run command, lan, wan endpoint, second bool) {
	for _, dev := range []string{"lan0", "wan0"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+dev+"/rp_filter", []byte("2\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run(nil, "ip", "route", "add", lanIP+"/32", "via", "10.0.1.2", "dev", "lan1")
	index, server, port, dev := 0, wanIP, 42000, "wan0"
	if second {
		index, server, port, dev = 1, "203.0.113.2", 42001, "wan1"
	}
	d := splitForwarding(t)
	v, views := networkPolicies(d, true)
	c := mappings(v, d["bindings"])[index]
	out, back := c.forwardLegs()
	if v.label(out.o) != "name:"+dev || v.label(back.i) != "name:wan0" || v.label(back.o) != "name:lan1" ||
		asAddr(4, out.point[1]).String() != server || out.point[3].Int64() != int64(port) {
		t.Fatal("expected split route")
	}
	table := parseRoutes(v, d["routes"])
	for _, f := range []flow{out, back} {
		hop, _ := table.lookup(f)
		if len(hop.outputs) != 1 || hop.outputs[0] != f.o {
			t.Fatal("unexpected split output", hop)
		}
	}
	run([]byte(format(`table ip split {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42000 udp dport 42001 dnat to %s:%d
 }
 chain gate {
  type filter hook forward priority filter; policy drop;
  iifname "lan0" oifname "%s" ct state new ip daddr %s udp dport %d counter accept comment "original"
  iifname "wan0" oifname "lan1" ct state established ip saddr %s udp sport %d counter accept comment "reply"
 }
}
`, server, port, dev, server, port, server, port)), "nft", "-f", "-")
	r := views[0].lookup(v, out)[0]
	if r == nil || !r.allow {
		t.Fatal("initial flow must be permitted")
	}
	lan(request{"send", 42000, "192.0.2.1", 42001})
	observe(t, run, "split "+dev, wan(request{Op: "read", Port: port}), packetSource(lanIP, 42000, true), map[string]int{"original": 1, "reply": 0})
	reply := func(label string, expected map[string]int) {
		_, policy := networkPolicies(d, true)
		r := policy[2].lookup(v, back)[1]
		wan(request{"send", port, lanIP, 42000})
		observe(t, run, label, lan(request{Op: "read", Port: 42000}), packetSource("192.0.2.1", 42001, r != nil && r.allow), expected)
	}
	reply("asymmetric reply", map[string]int{"original": 1, "reply": 1})
	denySecondReply(t, d)
	run([]byte(`flush chain ip split pre
flush chain ip split gate
add rule ip split gate iifname "wan0" oifname "lan1" ct state established ip saddr 198.51.100.2 udp sport 42000 counter accept comment "first"
add rule ip split gate iifname "wan0" oifname "lan1" ct state established ip saddr 203.0.113.2 udp sport 42001 counter drop comment "second"
`), "nft", "-f", "-")
	reply("reply after replacement", map[string]int{"first": 1 - index, "second": index})
}
