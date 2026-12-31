// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"math/big"
	"strings"
)

const profileVolumes = "dual-stack-volumes/v1"

// MeasureProfile checks both families in every profile context against the
// captured documents. Counts describe headers and never authorize a change.
func (e Engine) MeasureProfile(ctx context.Context, root string) (map[string]any, error) {
	if err := e.ready(ctx); err != nil {
		return nil, err
	}
	d := documents{"current": e.input.current, "candidate": e.input.candidate, "operator": e.input.operator}
	p, err := generate(ctx, "profile-measure", d, e.budget)
	if err != nil {
		return nil, err
	}
	return p.check(ctx, root, d)
}

func (v *volumes) addRegion(b region, w [5]*entry) {
	n := num(1)
	for _, x := range b {
		n.Mul(n, new(big.Int).Sub(x.end, x.lo))
	}
	a, z := w[0], w[1]
	same := a == nil && z == nil || a != nil && z != nil && a.index == z.index
	v.accumulate(n, a != nil && a.allow, z != nil && z.allow, same, profileFlags(w))
}

const measureImports = profileImports + `from Rattle.check_acl.crate.proofs.ProfileMeasure use
  Result, result, Exact, measured, Grid, masks
from Rattle.rattle_net_acl.specs.Mixed use trees, totals
`

// Emit a proof of the complete grid, including the empty tail of every
// line. The first element of each pair is always IPv4.
func (p *forest) measureGrid() ([]object, string) {
	size := len(p.v.links) + 2
	rows := make([]object, 0, 2*(size*size-1))
	var out strings.Builder
	var table, lines []string
	for i := 0; i < size; i++ {
		var line, cells []string
		for o := 0; o < size; o++ {
			if i+o == 0 {
				continue
			}
			name := format("at_%d_%d", i, o)
			var masks []string
			for _, rules := range p.all {
				var bits []string
				for _, r := range rules {
					bits = append(bits, format("%t", r.applies(p.v, i, o)))
				}
				masks = append(masks, "("+list(bits)+")")
			}
			fmt.Fprintf(&out, "mask_%s : masks policy (pair %d %d) ≡ %s\nmask_%s = refl\n", name, i, o, list(masks), name)
			var trees, pair []string
			for _, family := range []int{4, 6} {
				var totals volumes
				p.totals = &totals
				t := p.roots(i, o, family)
				trees = append(trees, format("(trees %s %s %s)", t[0], t[1], t[2]))
				counts, impact := totals.fields()
				rows = append(rows, object{"ingress": p.v.label(i), "egress": p.v.label(o),
					"family": family, "counts": counts, "impact": impact})
				var values []string
				for k := range totals {
					values = append(values, totals[k].String())
				}
				pair = append(pair, format("(result %d %d %d (totals %s))", i, o, family, strings.Join(values, " ")))
			}
			line = append(line, pair...)
			cells = append(cells, name)
			fmt.Fprintf(&out, "%s : Exact policy %d %d %s %s\n", name, i, o, pair[0], pair[1])
			fmt.Fprintf(&out, "%s = measured policy %d %d %s %s %s %s refl refl refl refl (refl, refl, refl, refl)\n",
				name, i, o, trees[0], trees[1], pair[0], pair[1])
		}
		table = append(table, "("+list(line)+")")
		lines = append(lines, proofList(cells))
	}
	data := list(table)
	fmt.Fprintf(&out, "abbrev pub table : List (List Result)\ntable = %s\n", data)
	fmt.Fprintf(&out, "pub complete : Grid policy table\ncomplete = (refl, %s, %s)\n", lines[0], proofList(lines[1:]))
	return rows, out.String()
}

func proofList(items []string) string {
	tail := "refl"
	for i := len(items) - 1; i >= 0; i-- {
		tail = format("(%s, %s)", items[i], tail)
	}
	return tail
}

// Bind the actual JSON fields in their output order, independently of the
// tree generator's numeric indices. Only internally generated values reach
// this function. Recheck compares untrusted JSON with a fresh result.
func reportGrid(v inventory, rows []object) string {
	width := len(v.links) + 2
	require(len(rows) == 2*(width*width-1), "incomplete measurement grid")
	var lines []string
	for i := 0; i < width; i++ {
		n := 2 * width
		if i == 0 {
			n -= 2
		}
		var line []string
		for _, r := range rows[:n] {
			c, a := r["counts"].(object), r["impact"].(object)
			line = append(line, format("(result %d %d %d (totals %s %s %s %s %s %s %s %s))",
				v.id(str(r["ingress"])), v.id(str(r["egress"])), r["family"],
				c["added"], c["removed"], c["unauthorized"], c["missing_management"], c["isolation_violation"],
				a["same_action_new_index"], a["violating"], a["unauthorized_and_forbidden"]))
		}
		lines = append(lines, "("+list(line)+")")
		rows = rows[n:]
	}
	return list(lines)
}

func profileMeasurement(ctx context.Context, d documents, budget int) proposal {
	v, views := networkPolicies(d, false)
	p := forest{work: work{ctx, budget}, all: views[0], v: v}
	rows, body := p.measureGrid()
	claim := measureImports + p.all.policy(v, "policy") +
		modelHashes(d, "policy", "current", "candidate", "operator") + body
	v2, copyViews := networkPolicies(d, false)
	link := measureImports + "from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, policy_hashes, complete\n" +
		copyViews[0].policy(v2, "submitted") + modelHashes(d, "submitted", "current", "candidate", "operator") +
		equalities("submitted", "policy", "", "_links", "_zones", "_hashes") + bindPolicyInputs(v2, d, false) +
		"pub verified : Grid submitted (" + reportGrid(v2, rows) + ")\nverified = complete\n"
	info := object{"schema": profileVolumes, "rows": rows, "work": budget - p.left, "leaves": p.leaves}
	return proposal{info, claim, link, analysisDeps["profile-measure"]}
}
