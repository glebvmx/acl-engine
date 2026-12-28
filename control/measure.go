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

type volumes [5]big.Int

func (v *volumes) add(b box, w winners) {
	old, next := allows(w[0]), allows(w[1])
	bad := w.violations()
	n := b.volume()
	for i, hit := range [...]bool{next && !old, old && !next, bad[0], bad[1], bad[2]} {
		if hit {
			v[i].Add(&v[i], n)
		}
	}
}

// Measure checks two change volumes and three invariant violation volumes
// on the same IPv4 partition. Counts overlap. No result authorizes installation.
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
from Rattle.check_acl.crate.proofs.Measure use checked, total, added, removed, unauthorized, missing, forbidden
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
from Rattle.check_acl.crate.proofs.Certificate use policies, tcp, udp, icmp
from Rattle.check_acl.crate.proofs.Measure use total, added, removed, unauthorized, missing, forbidden
from std.List use [], ◌∷◌
from std.Option use none, some
from std.Path use refl, ◌≡◌

abbrev pub submitted : Documents
submitted = record {
`)
	if err := writeInputRows(&link, e.input, guard); err != nil {
		return proposal{}, err
	}
	link.WriteString("}\npub bound : ReadAs submitted policies\nbound = (refl, refl)\n")
	counts := object{}
	for i, pred := range [...]string{"added", "removed", "unauthorized", "missing", "forbidden"} {
		key := pred
		if i >= 2 {
			key = reasons[i-2]
		}
		counts[key] = totals[i].String()
		fmt.Fprintf(&link, "pub count_%s : total %s (normalized submitted) tcp udp icmp ≡ %s\ncount_%s = refl\n", pred, pred, counts[key], pred)
	}
	info := object{"schema": "ipv4-volumes/v1", "counts": counts, "leaves": p.leaves}
	return proposal{info, proof.String(), link.String(), []string{"Input", "Measure"}}, nil
}
