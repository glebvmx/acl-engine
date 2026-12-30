// SPDX-License-Identifier: Apache-2.0

package control

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Read the validated chains again in source order. Use the submitted event
// numbers only as names, checking their one-to-one correspondence with the
// reachable source positions. One local equation per branch keeps shared
// targets shared, even when many jumps point to the same chain.
func bindChains(v inventory, rows []any, ids map[event]int) string {
	type base struct {
		name, hook, family, policy string
		rank, priority             int
	}
	var bases []base
	rules := make(map[string][]any)
	for _, item := range rows {
		row := item.(object)
		name := str(row["name"])
		rules[name] = array(row["rules"])
		if hook, ok := row["hook"]; ok {
			bases = append(bases, base{name, str(hook), str(row["family"]), str(row["policy"]),
				1 + pick(hook, "prerouting", "input", "forward", "output", "postrouting"),
				integer(row["priority"], -1<<31, 1<<31-1)})
		}
	}
	slices.SortFunc(bases, func(a, b base) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.priority, b.priority), cmp.Compare(a.name, b.name))
	})

	var out strings.Builder
	check := func(name, field, term string) {
		out.WriteString(format("pub chain_%s : input_%s ≡ %s\nchain_%s = refl\n", name, field, term, name))
	}
	labels := make([]string, len(ids))
	var schedule []string
	for _, b := range bases {
		id := func(name string, i int) int {
			n, ok := ids[event{b.name, name, i}]
			require(ok && n >= 0 && n < len(labels), "missing source event")
			return n
		}
		label := func(name string, i int, op string) int {
			n := id(name, i)
			require(labels[n] == "", "duplicate source event")
			index := "None"
			if i >= 0 {
				index = strconv.Itoa(i)
			}
			labels[n] = format("%q", strings.Join([]string{b.hook, b.family, strconv.Itoa(b.priority), b.name, name, index, op}, "/"))
			return n
		}
		ref := func(name string, i int) string {
			if i == len(rules[name]) {
				return "leave"
			}
			return format("input_code_%d", id(name, i))
		}
		af := [...]int{0, 4, 6}[pick(b.family, "inet", "ip", "ip6")]
		schedule = append(schedule, format("record { family = %d; hook = %d; priority = %d; policy = %t; event = %d; body = %s }",
			af, b.rank, b.priority+(1<<31), b.policy == "accept", label(b.name, -1, b.policy), ref(b.name, 0)))

		// Follow both jump and goto edges, regardless of the query's path.
		queue := []string{b.name}
		seen := make(map[string]bool)
		for len(queue) > 0 {
			name := queue[0]
			queue = queue[1:]
			if seen[name] {
				continue
			}
			seen[name] = true
			for i, item := range rules[name] {
				r := item.(object)
				op := str(r["op"])
				n := label(name, i, op)
				guard := "unconditional"
				if m, ok := r["match"].(object); ok {
					// Matches test membership only. The branch supplies the verdict.
					m["action"] = "permit"
					guard = format("(guarded record { guard = %s; predicate = %s })", sourceGuard(v, m), sourcePredicate(m))
				}
				next := ref(name, i+1)
				var hit string
				switch op {
				case "accept", "drop":
					hit = format("(verdict %t)", op == "accept")
				case "continue":
					hit = next
				case "return":
					hit = "leave"
				case "goto", "jump":
					target := str(r["target"])
					queue = append(queue, target)
					hit = ref(target, 0)
					if op == "jump" {
						hit = format("(jump %s %s)", hit, next)
					}
				default:
					panic(invalidDocument("invalid source operation"))
				}
				check(format("rule_%d", n), format("code_%d", n), format("branch %d %s %s %s", n, guard, hit, next))
			}
		}
	}
	require(!slices.Contains(labels, ""), "unexpected source event")
	check("schedule", "bases", list(schedule))
	check("labels", "labels", list(labels))
	return out.String()
}
