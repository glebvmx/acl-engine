// SPDX-License-Identifier: Apache-2.0

package control

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const execImports = `-- SPDX-License-Identifier: Apache-2.0
from Prim.Native.String use String
from Rattle.check_acl.crate.proofs.Execution use
  Frame, Base, Code, branch, leave, verdict, jump, guarded, unconditional, run, execute, ordered, same_trace, agrees
from Rattle.check_acl.crate.proofs.Interfaces use pair, any_side, other, named, in_zone, no_side
from Rattle.check_acl.crate.proofs.Network use header_ok
from std.Bool use Bool, true, false
from std.Path use refl, sym, ◌≡◌, ◌∙◌
from std.List use List, [], ◌∷◌
`

var hooks = []string{"prerouting", "input", "forward", "output", "postrouting"}
var hookPaths = [][]string{nil, {"prerouting", "input"}, {"prerouting", "forward", "postrouting"}, {"output", "postrouting"}}
var chainID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,30}$`)

type instruction struct {
	op, target string
	guard      *entry
}
type chain struct {
	name, hook, policy, family string
	version, priority          int
	code                       []instruction
}
type program struct {
	v      inventory
	order  []*chain
	chains map[string]*chain
}
type event struct {
	base, chain string
	index       int
}

func parseProgram(d documents) (program, flow) {
	snapshot := fields(document(d["snapshot"]), "interfaces chains")
	p := program{v: inventoryOf(snapshot["interfaces"]), chains: map[string]*chain{}}
	chains := array(snapshot["chains"])
	require(len(chains) <= 32, "chain limit")
	total := 0
	for _, item := range chains {
		row := fields(item, "family name rules", "hook policy priority")
		c := &chain{name: str(row["name"]), family: str(row["family"])}
		require(chainID.MatchString(c.name) && p.chains[c.name] == nil, "invalid or repeated chain")
		c.version = []int{4, 6, 0}[pick(c.family, "ip", "ip6", "inet")]
		if len(row) > 3 {
			c.hook = str(row["hook"])
			pick(c.hook, hooks...)
			c.policy = str(row["policy"])
			pick(c.policy, "accept", "drop")
			c.priority = integer(row["priority"], -1<<31, 1<<31-1)
			for _, old := range p.order {
				require(c.hook != old.hook || c.priority != old.priority || c.version*old.version != 0 && c.version != old.version, "ambiguous hook order")
			}
			p.order = append(p.order, c)
		}
		rules := array(row["rules"])
		total += len(rules)
		require(total <= 128, "rule limit")
		for _, raw := range rules {
			m := fields(raw, "op", "match target")
			ins := instruction{op: str(m["op"])}
			pick(ins.op, "accept", "drop", "continue", "return", "jump", "goto")
			target, has := m["target"]
			require(has == (ins.op == "jump" || ins.op == "goto"), "invalid target")
			if has {
				ins.target = str(target)
				require(chainID.MatchString(ins.target), "invalid target")
			}
			if match, ok := m["match"]; ok {
				guard := fields(match, "src dst protocol", "iif oif sport dport")
				guard["action"] = "permit"
				e := parseEntry(p.v, guard, 0)
				require(c.version == 0 || e.family == c.version, "match outside chain family")
				ins.guard = &e
			}
			c.code = append(c.code, ins)
		}
		p.chains[c.name] = c
	}
	slices.SortFunc(p.order, func(a, b *chain) int {
		if a.hook != b.hook {
			return slices.Index(hooks, a.hook) - slices.Index(hooks, b.hook)
		}
		if a.priority != b.priority {
			return a.priority - b.priority
		}
		return strings.Compare(a.name, b.name)
	})
	sizes := map[string]int{}
	var size func(*chain) int
	size = func(c *chain) int {
		if n, ok := sizes[c.name]; ok {
			require(n > 0, "chain recursion")
			return n
		}
		sizes[c.name] = -1
		sum := 1 + len(c.code)
		for _, r := range c.code {
			if r.target != "" {
				sub := p.chains[r.target]
				require(sub != nil && sub.hook == "" && sub.version == c.version, "bad chain reference")
				sum = min(1025, sum+size(sub))
			}
		}
		sizes[c.name] = sum
		return sum
	}
	for _, c := range p.chains {
		size(c)
	}
	expanded := 0
	for _, c := range p.order {
		expanded += size(c)
	}
	require(expanded <= 1024, "chain expansion limit")
	return p, parseFlow(p.v, document(d["query"]))
}
func (p program) evaluate(f flow) (string, []event) {
	trace := []event{}
	for _, base := range p.order {
		if base.version != 0 && base.version != f.f || !slices.Contains(hookPaths[path(f.i, f.o)], base.hook) {
			continue
		}
		i, o := f.i, f.o
		if base.hook == "postrouting" {
			i = 0
		}
		if base.hook == "prerouting" {
			o = 0
		}
		var visit func(*chain) string
		visit = func(c *chain) string {
			for n, r := range c.code {
				if e := r.guard; e != nil && (!e.applies(p.v, i, o) || e.family != f.f || e.proto != f.proto || !e.bounds.has(f.point)) {
					continue
				}
				trace = append(trace, event{base.name, c.name, n})
				switch r.op {
				case "return":
					return ""
				case "continue":
					continue
				case "accept", "drop":
					return r.op
				default:
					res := visit(p.chains[r.target])
					if res != "" || r.op == "goto" {
						return res
					}
				}
			}
			return ""
		}
		verdict := visit(base)
		if verdict == "" {
			trace = append(trace, event{base.name, base.name, -1})
			verdict = base.policy
		}
		if verdict == "drop" {
			return verdict, trace
		}
	}
	return "accept", trace
}
func (p program) describe(e event) (object, string) {
	c := p.chains[e.base]
	op := c.policy
	var index any
	label := "None"
	if e.index >= 0 {
		index = e.index
		label = strconv.Itoa(e.index)
		op = p.chains[e.chain].code[e.index].op
	}
	return object{"hook": c.hook, "family": c.family, "priority": c.priority, "base": e.base, "chain": e.chain, "rule": index, "op": op}, format("%q", format("%s/%s/%d/%s/%s/%s/%s", c.hook, c.family, c.priority, e.base, e.chain, label, op))
}

func (p program) normalize(d documents, f flow, name string) (string, map[event]int) {
	ids := map[event]int{}
	var labels, lines, schedule, inventory []string
	id := func(e event) int {
		if n, ok := ids[e]; ok {
			return n
		}
		_, label := p.describe(e)
		ids[e] = len(labels)
		labels = append(labels, label)
		return ids[e]
	}
	for _, base := range p.order {
		memo := map[string]string{}
		var code func(*chain) string
		code = func(c *chain) string {
			if term, ok := memo[c.name]; ok {
				return term
			}
			rest := "leave"
			for j := len(c.code) - 1; j >= 0; j-- {
				r := c.code[j]
				guard := "unconditional"
				if r.guard != nil {
					guard = "(guarded " + r.guard.term() + ")"
				}
				hit := "leave"
				switch r.op {
				case "accept", "drop":
					hit = format("(verdict %t)", r.op == "accept")
				case "continue":
					hit = rest
				case "jump", "goto":
					hit = code(p.chains[r.target])
					if r.op == "jump" {
						hit = "(jump " + hit + " " + rest + ")"
					}
				}
				n := id(event{base.name, c.name, j})
				key := format("%s_code_%d", name, n)
				lines = append(lines, format("abbrev %s : Code\n%s = branch %d %s %s %s", key, key, n, guard, hit, rest))
				rest = key
			}
			memo[c.name] = rest
			return rest
		}
		fallback := id(event{base.name, base.name, -1})
		body := code(base)
		schedule = append(schedule, format("record { family = %d; hook = %d; priority = %d; policy = %t; event = %d; body = %s }", base.version, slices.Index(hooks, base.hook)+1, base.priority+1<<31, base.policy == "accept", fallback, body))
	}
	frame := format("record { path = pair %d %d; zones = %s; header = %s }", f.i, f.o, intsTerm(p.v.assignment), f.header())
	for i, k := range p.v.links {
		inventory = append(inventory, strconv.Quote(k+"/"+p.v.zones[p.v.assignment[i]-2]))
	}
	for _, row := range [][3]string{
		{"packet", "Frame", frame}, {"bases", "List Base", list(schedule)}, {"hashes", "List String", d.hashList("snapshot", "query")}, {"expected", "Bool", strconv.FormatBool(f.expected == "accept")}, {"labels", "List String", list(labels)}, {"inventory", "List String", list(inventory)}} {
		key := name + "_" + row[0]
		lines = append(lines, format("abbrev pub %s : %s\n%s = %s", key, row[1], key, row[2]))
	}
	return strings.Join(lines, "\n") + "\n", ids
}
func executionProposal(d documents) proposal {
	p, f := parseProgram(d)
	actual, trace := p.evaluate(f)
	term, events := p.normalize(d, f, "model")
	ids := []int{}
	details := []object{}
	for _, e := range trace {
		i, ok := events[e]
		require(ok, "missing trace entry")
		ids = append(ids, i)
		row, _ := p.describe(e)
		details = append(details, row)
	}
	result := format("record { accept = %t; trace = %s }", actual == "accept", intsTerm(ids))
	claim := execImports + term + format(`
pub valid : header_ok model_packet.header ≡ true
valid = refl
pub sorted : ordered model_packet 0 0 model_bases ≡ true
sorted = refl
pub observed : execute model_packet model_bases ≡ %s
observed = refl
pub reference : run model_packet model_bases ≡ %s
reference = sym (same_trace model_packet model_bases) ∙ observed
pub matches_query : agrees model_expected (run model_packet model_bases) ≡ %t
matches_query = refl
`, result, result, actual == f.expected)
	q, input := parseProgram(d)
	submitted, _ := q.normalize(d, input, "input")
	link := execImports + `from Rattle.check_acl.crate.proofs.Certificate use
  model_packet, model_bases, model_labels, model_inventory, model_hashes, model_expected, observed, reference, matches_query
` + submitted + equalities("input", "model", "_packet", "_bases", "_labels", "_inventory", "_hashes", "_expected") + format(`
pub bound : ordered input_packet 0 0 input_bases ≡ true
bound = refl
pub checked : run input_packet input_bases ≡ %s
checked = reference
pub compiled : execute input_packet input_bases ≡ %s
compiled = observed
pub confirmed : agrees input_expected (run input_packet input_bases) ≡ %t
confirmed = matches_query
`, result, result, actual == f.expected)
	status := "MATCH"
	if actual != f.expected {
		status = "FAIL"
	}
	return proposal{object{"schema": "execution/v1", "status": status, "query": document(d["query"]), "verdict": actual, "trace": details, "path": slices.Clone(hookPaths[path(f.i, f.o)])}, claim, link, []string{"Network", "Interfaces", "Profile", "Execution"}}
}
