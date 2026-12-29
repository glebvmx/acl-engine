// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"strings"
	"testing"
)

func forwardDocs(t *testing.T, candidate string) documents {
	return docsFor(t, "forwarding", "tracking-current", "tracking-"+candidate, "tracking-operator",
		"forward-bindings", "forward-routes", "forward-pin")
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
}

func TestForwardingLimits(t *testing.T) {
	for _, key := range []string{"bindings", "routes"} {
		d := forwardDocs(t, "approved")
		d[key] = append(d[key], ' ')
		rejectModel(t, "forwarding", d, DefaultBudget)
	}
	rejectModel(t, "forwarding", forwardDocs(t, "approved"), 1)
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
