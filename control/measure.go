// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

var volumePredicates = [...]string{
	"added", "removed", "unauthorized", "missing", "forbidden",
	"same_action_new_index", "violating", "unauthorized_and_forbidden",
}

type volumes [len(volumePredicates)]big.Int

func (v *volumes) add(b box, w winners) {
	old, next := allows(w[0]), allows(w[1])
	sameIndex := w[0] == nil && w[1] == nil ||
		w[0] != nil && w[1] != nil && w[0].index == w[1].index
	v.accumulate(b.volume(), old, next, sameIndex, w.violations())
}

func (v *volumes) accumulate(n *big.Int, old, next, sameIndex bool, bad [3]bool) {
	for i, hit := range [...]bool{
		next && !old, old && !next, bad[0], bad[1], bad[2],
		old == next && !sameIndex, bad[0] || bad[1] || bad[2], bad[0] && bad[2],
	} {
		if hit {
			v[i].Add(&v[i], n)
		}
	}
}

// Measure checks access changes, winning index changes and overlapping
// violations on the same IPv4 partition. No result authorizes installation.
func (e Engine) Measure(ctx context.Context, root string) (map[string]any, error) {
	p, err := e.measurement(ctx)
	if err != nil {
		return nil, err
	}
	return p.check(ctx, root, documents{"current": e.input.current, "candidate": e.input.candidate, "operator": e.input.operator})
}

func (e Engine) measurement(ctx context.Context) (proposal, error) {
	if err := e.ready(ctx); err != nil {
		return proposal{}, err
	}
	all, err := parsePolicies(e.input, false)
	if err != nil {
		return proposal{}, err
	}
	if all.size() > 2*MaxRules+64 {
		return proposal{}, errors.New("certificate rule limit")
	}
	var totals volumes
	p := partition{work: work{ctx, e.budget}, all: all, totals: &totals}
	var proof strings.Builder
	proof.WriteString(`from Rattle.check_acl.crate.proofs.Coverage use root
from Rattle.check_acl.crate.proofs.Measure use checked
` + certificateHeader)
	for i, group := range all {
		fmt.Fprintf(&proof, "  %s = %s;\n", names[i], ruleList(group))
	}
	proof.WriteString("}\n")
	for _, proto := range protocols {
		group := all.selectRules(func(r *rule) bool { return r.protocol == proto })
		b := domain(proto)
		tree, err := p.visit(proto, group, b)
		if err != nil {
			return proposal{}, err
		}
		fmt.Fprintf(&proof, "abbrev pub %s : Tree\n%s = %s\n", proto, proto, tree)
		fmt.Fprintf(&proof, "pub valid_%s : checked policies (root %d %d) %s ≡ true\nvalid_%s = refl\n", proto, numbers[proto], b[3].end-1, proto, proto)
	}
	var guard map[string]json.RawMessage
	if err := json.Unmarshal(e.input.operator, &guard); err != nil {
		return proposal{}, err
	}
	var link strings.Builder
	link.WriteString(`from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs, normalized
from Rattle.check_acl.crate.proofs.Certificate use policies, tcp, udp, icmp, valid_tcp, valid_udp, valid_icmp
from Rattle.check_acl.crate.proofs.Measure use total, selected, cardinality, checked_cardinality, ` + strings.Join(volumePredicates[:], ", ") + `
from std.List use [], ◌∷◌
from std.Option use none, some
from std.Path use refl, ◌≡◌, sym, ◌∙◌

abbrev pub submitted : Documents
submitted = record {
`)
	if err := writeInputRows(&link, e.input, guard); err != nil {
		return proposal{}, err
	}
	link.WriteString("}\npub bound : ReadAs submitted policies\nbound = (refl, refl)\n")
	counts, impact := totals.fields()
	for i, pred := range volumePredicates {
		value := totals[i].String()
		fmt.Fprintf(&link, "pub count_%s : total %s (normalized submitted) tcp udp icmp ≡ %s\ncount_%s = refl\n", pred, pred, value, pred)
		// Relate the checked number to direct membership in the IPv4 set.
		fmt.Fprintf(&link, `pub size_%[1]s : cardinality (selected %[1]s (normalized submitted)) ≡ %[2]s
size_%[1]s = sym (checked_cardinality %[1]s (normalized submitted) tcp udp icmp valid_tcp valid_udp valid_icmp) ∙ count_%[1]s
`, pred, value)
	}
	info := object{"schema": "ipv4-volumes/v1", "counts": counts, "impact": impact, "leaves": p.leaves}
	return proposal{info, proof.String(), link.String(), analysisDeps["measure"]}, nil
}

func (v *volumes) fields() (object, object) {
	counts, impact := object{}, object{}
	for i, pred := range volumePredicates {
		value := v[i].String()
		switch {
		case i < 2:
			counts[pred] = value
		case i < 2+len(reasons):
			counts[reasons[i-2]] = value
		default:
			impact[pred] = value
		}
	}
	return counts, impact
}
