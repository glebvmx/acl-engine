// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"strings"
	"testing"
)

func hookDocs(t *testing.T) documents { return docsFor(t, "execution", "hooks", "hooks-query") }

// Feed exactly the same packets to the proof checker and to the isolated router.
const lan6 = "2001:db8:1::"
const wan6 = "2001:db8:2::"

type hookProbe struct {
	family                   int
	path, src, dst, iif, oif string
	port                     int
}

func hookProbes() []hookProbe {
	var probes []hookProbe
	for _, af := range []int{4, 6} {
		lan, gateway, local, wan := lanIP, "192.0.2.1", "198.51.100.1", wanIP
		if af == 6 {
			lan, gateway, local, wan = lan6+"2", lan6+"1", wan6+"1", wan6+"2"
		}
		for _, port := range []int{42000, 42001} {
			probes = append(probes,
				hookProbe{af, "input", lan, gateway, "name:lan0", "absent", port},
				hookProbe{af, "output", local, wan, "absent", "name:wan0", port},
				hookProbe{af, "forward", lan, wan, "name:lan0", "name:wan0", port})
		}
	}
	return probes
}

// Independent expectations for the proof trace and the Linux counter deltas.
// Each step names a chain and its winning rule or policy, then its operation.
type hookTuple struct {
	family int
	path   string
	port   int
}

type hookExpected struct{ verdict, steps string }

var hookMatrix = map[hookTuple]hookExpected{
	{4, "input", 42000}:   {"accept", "before.policy/accept local.0/accept"},
	{4, "input", 42001}:   {"drop", "before.policy/accept local.policy/drop"},
	{6, "input", 42000}:   {"drop", "before.policy/accept local.policy/drop"},
	{6, "input", 42001}:   {"drop", "before.policy/accept local.policy/drop"},
	{4, "output", 42000}:  {"accept", "send.0/return send.policy/accept after.policy/accept"},
	{4, "output", 42001}:  {"accept", "send.0/return send.policy/accept after.policy/accept"},
	{6, "output", 42000}:  {"accept", "send.0/return send.policy/accept after.policy/accept"},
	{6, "output", 42001}:  {"accept", "send.0/return send.policy/accept after.policy/accept"},
	{4, "forward", 42000}: {"accept", "before.policy/accept early.0/accept late.0/jump inspect.0/goto finish.0/return late.policy/accept after.policy/accept"},
	{4, "forward", 42001}: {"drop", "before.policy/accept early.0/accept late.0/jump inspect.0/goto finish.0/return late.1/drop"},
	{6, "forward", 42000}: {"drop", "before.policy/accept early.0/accept only6.policy/drop"},
	{6, "forward", 42001}: {"drop", "before.policy/accept early.0/accept only6.policy/drop"},
}

func (h hookProbe) key() hookTuple { return hookTuple{h.family, h.path, h.port} }

func completeHooks(probes []hookProbe) bool {
	seen := map[hookTuple]bool{}
	for _, h := range probes {
		if _, ok := hookMatrix[h.key()]; !ok || seen[h.key()] {
			return false
		}
		seen[h.key()] = true
	}
	return len(seen) == 12 && len(hookMatrix) == len(seen)
}

func TestHookMatrix(t *testing.T) {
	rows := hookProbes()
	if !completeHooks(rows) {
		t.Fatal("incomplete hook matrix", rows)
	}
	for i := range rows {
		missing := append(append([]hookProbe{}, rows[:i]...), rows[i+1:]...)
		if completeHooks(missing) || completeHooks(append(missing, missing[0])) || completeHooks(append(rows, rows[i])) {
			t.Fatal("accepted missing or duplicate hook", rows[i])
		}
	}
}

func checkHookTrace(t *testing.T, h hookProbe, verdict string, trace []object) {
	t.Helper()
	want := hookMatrix[h.key()]
	var steps []string
	for _, event := range trace {
		rule := "policy"
		if event["rule"] != nil {
			rule = format("%d", event["rule"])
		}
		steps = append(steps, format("%s.%s/%s", event["chain"], rule, event["op"]))
	}
	if verdict != want.verdict || strings.Join(steps, " ") != want.steps {
		t.Fatal(h.key(), verdict, steps, "expected", want)
	}
}

func (h hookProbe) docs(t *testing.T) documents {
	d := hookDocs(t)
	d["query"] = encodeTest(t, object{"src": h.src, "dst": h.dst, "iif": h.iif, "oif": h.oif,
		"protocol": "udp", "sport": 43000, "dport": h.port, "expected": "accept"})
	return d
}

func TestExecutionTrace(t *testing.T) {
	d := hookDocs(t)
	p := modelCase(t, "execution", d, "FAIL")
	trace := p.report["trace"].([]object)
	if len(trace) != 6 {
		t.Fatal(trace)
	}
	for i, k := range []string{"before", "early", "late", "inspect", "finish", "late"} {
		if trace[i]["chain"] != k || trace[i]["op"] != []string{"accept", "accept", "jump", "goto", "return", "drop"}[i] {
			t.Fatal(trace)
		}
	}
	mutate(t, p, "accept = false; trace", "accept = true; trace")
	mutate(t, p, "trace = ", "trace = 104 ∷ ")
	d["query"] = []byte(strings.Replace(string(d["query"]), "accept", "drop", 1))
	q, err := generate(context.Background(), "execution", d, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	rejectProof(t, p, p.claim, q.binding)
	d = hookDocs(t)
	d["snapshot"] = []byte(strings.Replace(string(d["snapshot"]), "goto", "jump", 1))
	p = modelCase(t, "execution", d, "MATCH")
	trace = p.report["trace"].([]object)
	if trace[len(trace)-2]["chain"] != "inspect" || trace[len(trace)-2]["rule"] != 1 {
		t.Fatal(trace)
	}
}

func TestProfileLowering(t *testing.T) {
	d := docsFor(t, "execution", "acl-chain", "acl-query")
	s := document(d["snapshot"]).(object)
	a := docsFor(t, "profile", "current", "profile-approved", "profile-operator")
	if !sameJSON(s["acl"], document(a["candidate"])) || !sameJSON(s["interfaces"], document(a["operator"]).(object)["interfaces"]) {
		t.Fatal("example differs from profile inputs")
	}
	p := modelCase(t, "execution", d, "MATCH")
	trace := p.report["trace"].([]object)
	if len(trace) != 1 || trace[0]["hook"] != "input" || trace[0]["rule"] != 2 {
		t.Fatal(trace)
	}
	// Alter only a skipped IPv4 rule in both copies of the emitted
	// program. The query still matches, so the body equality must fail.
	change := func(term, prefix string) string {
		changed := strings.Replace(term, "(verdict true) "+prefix+"_code_2", "(verdict false) "+prefix+"_code_2", 1)
		if term == changed {
			t.Fatal("missing skipped branch", prefix)
		}
		return changed
	}
	rejectProof(t, p, change(p.claim, "model"), change(p.binding, "input"))
	q := document(d["query"]).(object)
	q["iif"] = "name:wan0"
	d["query"] = encodeTest(t, q)
	p = modelCase(t, "execution", d, "FAIL")
	if p.report["trace"].([]object)[0]["rule"] != 1 {
		t.Fatal(p.report)
	}
	for _, sides := range [][2]string{{"absent", "other"}, {"other", "name:wan0"}} {
		q["iif"], q["oif"] = sides[0], sides[1]
		q["expected"] = "drop"
		d["query"] = encodeTest(t, q)
		p = modelCase(t, "execution", d, "MATCH")
		if p.report["trace"].([]object)[0]["rule"] != nil {
			t.Fatal("expected implicit deny", p.report)
		}
	}
	s["acl"] = []any{}
	d["snapshot"] = encodeTest(t, s)
	modelCase(t, "execution", d, "MATCH")
	for _, bad := range []any{nil, []any{nil}, make([]any, 129)} {
		s["acl"] = bad
		d["snapshot"] = encodeTest(t, s)
		rejectModel(t, "execution", d, DefaultBudget)
	}
	s["acl"], s["chains"] = []any{}, []any{}
	d["snapshot"] = encodeTest(t, s)
	rejectModel(t, "execution", d, DefaultBudget)
}
func TestHookVisibility(t *testing.T) {
	d := hookDocs(t)
	m := document(d["snapshot"]).(object)
	c := array(m["chains"])
	guard := array(c[0].(object)["rules"])[1].(object)["match"]
	c[4].(object)["rules"] = []object{{"op": "drop", "match": guard}, {"op": "continue"}}
	end := document(encodeTest(t, guard)).(object)
	end["iif"] = "absent"
	c[5].(object)["rules"] = []object{{"op": "drop", "match": end}}
	c[0].(object)["rules"] = []any{}
	d["snapshot"] = encodeTest(t, m)
	p := modelCase(t, "execution", d, "FAIL")
	trace := p.report["trace"].([]object)
	if len(trace) != 5 || trace[0]["op"] != "continue" || trace[4]["hook"] != "postrouting" {
		t.Fatal(trace)
	}
	var checked []hookProbe
	for _, h := range hookProbes() {
		status := "FAIL"
		if h.path == "output" || h.family == 4 && h.port == 42000 {
			status = "MATCH"
		}
		p := modelCase(t, "execution", h.docs(t), status)
		trace := p.report["trace"].([]object)
		checkHookTrace(t, h, str(p.report["verdict"]), trace)
		var chain string
		step := len(trace) - 1
		var rule any
		switch h.path {
		case "output":
			chain, step = "send", 1
		case "input":
			chain = "local"
			if status == "MATCH" {
				rule = 0
			}
		case "forward":
			chain = "only6"
			if h.family == 4 {
				chain = "after"
				if status == "FAIL" {
					chain, rule = "late", 1
				}
			}
		}
		if step < 0 || step >= len(trace) || trace[step]["base"] != chain || trace[step]["rule"] != rule {
			t.Fatal(h, trace)
		}
		checked = append(checked, h)
	}
	if !completeHooks(checked) {
		t.Fatal("incomplete proof coverage", checked)
	}
}
func TestExecutionValidation(t *testing.T) {
	d := hookDocs(t)
	original := d["snapshot"]
	for _, bad := range []object{{"priority": -10}, {"priority": false}, {"priority": 1 << 31}, {"policy": "return"}, {"hook": "ingress"}, {"name": "send"}, {"family": "arp"}, {"rules": []object{{"op": "dnat"}}}, {"rules": []object{{"op": "accept", "ct": "new"}}}} {
		m := document(original).(object)
		chain := array(m["chains"])[0].(object)
		for k, v := range bad {
			chain[k] = v
		}
		d["snapshot"] = encodeTest(t, m)
		rejectModel(t, "execution", d, DefaultBudget)
	}
	for _, target := range []string{"inspect", "missing", "late", "send", "alien"} {
		m := document(original).(object)
		cs := array(m["chains"])
		m["chains"] = append(cs, object{"name": "alien", "family": "ip6", "rules": []any{}})
		cs[2].(object)["rules"] = []object{{"op": "jump", "target": target}}
		d["snapshot"] = encodeTest(t, m)
		rejectModel(t, "execution", d, DefaultBudget)
	}
	d = hookDocs(t)
	orig := d["query"]
	for _, bad := range []object{{"fragment": true}, {"sport": false}, {"protocol": "icmp"}, {"src": "::"}, {"oif": "name:fake"}, {"iif": "absent", "oif": "absent"}} {
		q := document(orig).(object)
		for k, v := range bad {
			q[k] = v
		}
		d["query"] = encodeTest(t, q)
		rejectModel(t, "execution", d, DefaultBudget)
	}
	d = hookDocs(t)
	cs := []object{{"name": "c0", "family": "inet", "rules": []any{}}}
	for i := 1; i <= 10; i++ {
		r := object{"op": "jump", "target": format("c%d", i-1)}
		cs = append(cs, object{"name": format("c%d", i), "family": "inet", "rules": []object{r, r}})
	}
	cs[10]["hook"] = "input"
	cs[10]["priority"] = 0
	cs[10]["policy"] = "drop"
	d["snapshot"] = encodeTest(t, object{"chains": cs, "interfaces": object{"lan0": "LAN", "wan0": "WAN"}})
	_, e := generate(context.Background(), "execution", d, DefaultBudget)
	if e == nil || e.Error() != "chain expansion limit" {
		t.Fatal(e)
	}
}
