// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"strings"
)

var shadowModules = []string{"Coverage", "Input", "PacketSets", "Shadow"}

// Bind every checked position to the same model versions, even when
// individual proof calls release the workspace lock between positions.
func shadowModels(ctx context.Context, root string) (map[string]string, error) {
	models := map[string]string{}
	for _, module := range shadowModules {
		data, err := readRegular(ctx, modelPath(root, module), 4<<20)
		if err != nil {
			return nil, err
		}
		models[modelKey(module)] = digest(data)
	}
	return models, nil
}

// Check the same four modules for a single result and every row of a
// complete report. Read each file only once per pass. An empty ACL has
// no proof rows and carries only the separately checked specification.
func checkShadowModels(ctx context.Context, root, mode string, report object) error {
	rows := []any{report}
	if mode == "shadows" {
		var ok bool
		rows, ok = report["rules"].([]any)
		if !ok || len(rows) > MaxRules {
			return errors.New("expected shadow rows")
		}
		if len(rows) == 0 {
			return nil
		}
	}
	models, err := shadowModels(ctx, root)
	if err != nil {
		return err
	}
	for _, raw := range rows {
		row, ok := raw.(object)
		spec, _ := row["spec_sha256"].(string)
		if !ok || spec != report["spec_sha256"] {
			return errors.New("inconsistent shadow specifications")
		}
		for _, name := range shadowModules {
			key := modelKey(name)
			got, _ := row[key].(string)
			if !validProofIDs(got) {
				return errors.New("missing or invalid proof model digest: " + name)
			}
			if got != models[key] {
				return errors.New("proof model changed: " + name)
			}
		}
	}
	return ctx.Err()
}

// Comparing half-open CIDR intervals is equivalent to checking for
// disagreement on the shorter prefix in Shadow.antt.
func directlyApart(r, s rule) bool {
	if r.protocol != s.protocol {
		return true
	}
	for i := range r.bounds {
		a, b := r.bounds[i], s.bounds[i]
		if (i < 2 || r.protocol != "icmp") && (a.end <= b.lo || b.end <= a.lo) {
			return true
		}
	}
	return false
}

// Mirror encloses in Shadow.antt. Parsed CIDRs and port ranges are
// half-open intervals. ICMP has a single canonical port pair.
func directlyCovered(r, s rule) bool {
	return r.protocol == s.protocol && covers(s.bounds, r.bounds)
}

// A missing winning packet is only a hint. Prove coverage by the union
// using the same three partition trees as an individual FULL proof.
// Shadow.antt reconstructs this filtered prefix from the original rules.
func joinedLabel(cost *work, prefix []rule, r rule) (object, string, error) {
	if err := cost.spend(len(prefix) + 1); err != nil {
		return nil, "", err
	}
	var touching []rule
	for _, s := range prefix {
		if !directlyApart(r, s) {
			s.permit = true
			touching = append(touching, s)
		}
	}
	r.index, r.permit = 0, true
	var meter traversalMeter
	hits, trees, err := proposeTracked(cost.ctx, policies{touching, {r}}, cost.left, false, &meter)
	if err != nil {
		return nil, "", err
	}
	if err := cost.spend(meter.spent); err != nil {
		return nil, "", err
	}
	if len(hits) != 0 {
		// A stale sweep hint cannot turn a live rule into a FULL label.
		return nil, "", nil
	}
	row := object{"index": len(prefix), "status": "FULL", "witnesses": object{}}
	return row, format("(joined %s %s %s)", trees[0], trees[1], trees[2]), nil
}

// Charge a complete prefix scan per search. A nil row requires an
// individual proof at this position against the same ordered input.
func batchLabel(cost *work, prefix []rule, r rule, live point) (object, string, error) {
	i := len(prefix)
	if err := cost.spend(i + 1); err != nil {
		return nil, "", err
	}
	apart := true
	for _, s := range prefix {
		if directlyCovered(r, s) {
			return object{"index": i, "status": "FULL", "witnesses": object{}}, "hidden", nil
		}
		if !directlyApart(r, s) {
			apart = false
		}
	}
	if !apart {
		if err := cost.spend(2*i + 1); err != nil {
			return nil, "", err
		}
		b := overlapWitness(prefix, r)
		// The sweep supplies only a hint. Verify both membership and
		// first-match order before asking AnTT to certify the packet.
		// A rule hidden by a union has no winning cell. Even when the
		// all-zero point lies inside that rule, a prior rule matches it.
		if b == nil {
			return nil, "", nil
		}
		if !r.bounds.contains(live) {
			return joinedLabel(cost, prefix, r)
		}
		for _, prior := range prefix {
			if prior.protocol == r.protocol && prior.bounds.contains(live) {
				return joinedLabel(cost, prefix, r)
			}
		}
		l := witness(r.protocol, live, winners{})
		row := object{"index": i, "status": "PARTIAL", "witnesses": object{"blocked": barePacket(*b), "live": barePacket(l)}}
		return row, format("(mixed %s %s)", packetTerm(*b), packetTerm(l)), nil
	}
	return object{"index": i, "status": "NONE", "witnesses": object{}}, "clear", nil
}

func batchLabels(cost *work, rules []rule, live []point) ([]object, []string, error) {
	if len(live) != len(rules) {
		return nil, nil, errors.New("incomplete shadow sweep")
	}
	rows := make([]object, len(rules))
	terms := make([]string, len(rules))
	size := 0
	for i, r := range rules {
		row, term, err := batchLabel(cost, rules[:i], r, live[i])
		if err != nil {
			return nil, nil, err
		}
		// Bound the retained trees before assembling the complete claim.
		// checkModel also enforces the limit including the ACL and headers.
		size += len(term)
		if size > 4<<20 {
			return nil, nil, errors.New("shadow labels exceed proof size limit")
		}
		rows[i], terms[i] = row, term
	}
	return rows, terms, nil
}

func batchShadowProof(data []byte, rules []rule, start int, labels []string) (proposal, error) {
	end := start + len(labels)
	original, err := bindingRows(data)
	if err != nil {
		return proposal{}, err
	}
	extra := ""
	for _, term := range labels {
		if strings.HasPrefix(term, "(joined ") {
			extra = `from Rattle.check_acl.crate.proofs.Shadow use joined
from Rattle.check_acl.crate.proofs.Coverage use cut, leaf, source, destination, source_port, destination_port
`
			break
		}
	}
	claim := format(`-- SPDX-License-Identifier: Apache-2.0
from Rattle.rattle_net_acl.specs use Rule
from Rattle.check_acl.crate.proofs.Shadow use Label, clear, mixed, hidden, Correct, certify_list
%sfrom std.Bool use true, false
from std.List use List, [], ◌∷◌
from std.Path use refl

abbrev pub before : List Rule
before = %s
abbrev pub rules : List Rule
rules = %s
abbrev pub after : List Rule
after = %s
abbrev pub labels : List Label
labels = %s

pub checked : Correct before rules after labels
checked = certify_list before rules after labels refl refl
`, extra, ruleList(rules[:start]), ruleList(rules[start:end]), ruleList(rules[end:]), list(labels))
	link := format(`-- SPDX-License-Identifier: Apache-2.0
from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs
from Rattle.check_acl.crate.proofs.Shadow use Correct, append, count
from Rattle.rattle_net_acl.specs use ipv4_policy_ok
from std.Bool use true
from Rattle.check_acl.crate.proofs.Certificate use before, rules, after, labels, checked
from std.List use [], ◌∷◌
from std.Option use none, some
from std.Path use refl, ◌≡◌

abbrev pub submitted : Documents
submitted = record { current = %s; candidate = []; exceptions = []; management = []; forbidden = []; }
pub bound : ReadAs submitted (record {
  current = append before (append rules after); candidate = []; exceptions = []; management = []; forbidden = [];
})
bound = (refl, refl)
pub bounded : ipv4_policy_ok (append before (append rules after)) ≡ true
bounded = refl
pub position : count before ≡ %d
position = refl
pub length : count rules ≡ %d
length = refl
pub verified : Correct before rules after labels
verified = checked
`, original, start, len(labels))
	return proposal{object{}, claim, link, shadowModules[1:]}, nil
}

func checkedPositions(ctx context.Context, root string, data []byte, rules []rule, live []point, cost *work) ([]object, error) {
	if len(rules) == 0 {
		return []object{}, nil
	}
	models, err := shadowModels(ctx, root)
	if err != nil {
		return nil, err
	}
	rows, terms, err := batchLabels(cost, rules, live)
	if err != nil {
		return nil, err
	}
	d := documents{"acl": data}
	// A run carries the real prefix and suffix. Its labels therefore
	// refer to global indices, including any earlier individual proofs.
	for i := 0; i < len(rows); {
		if rows[i] == nil {
			p, err := proveShadow(cost, data, rules, i)
			if err != nil {
				return nil, err
			}
			rows[i], err = p.check(ctx, root, d)
			if err != nil {
				return nil, err
			}
			i++
			continue
		}
		start := i
		for i < len(rows) && rows[i] != nil {
			i++
		}
		if err := cost.spend(len(rules)); err != nil {
			return nil, err
		}
		p, err := batchShadowProof(data, rules, start, terms[start:i])
		if err != nil {
			return nil, err
		}
		evidence, err := p.check(ctx, root, d)
		if err != nil {
			return nil, err
		}
		for _, row := range rows[start:i] {
			for k, v := range evidence {
				row[k] = v
			}
		}
	}
	for _, row := range rows {
		for k, v := range models {
			if row[k] != v {
				return nil, errors.New("inconsistent shadow models")
			}
		}
	}
	if err := requireModels(ctx, root, models, shadowModules...); err != nil {
		return nil, err
	}
	return rows, nil
}
