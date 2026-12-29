// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"path/filepath"
)

var shadowModules = []string{"Coverage", "Input", "PacketSets", "Shadow"}

// Bind every checked position to the same model versions, even when
// individual proof calls release the workspace lock between positions.
func shadowModels(ctx context.Context, root string) (map[string]string, error) {
	models := map[string]string{}
	for _, module := range shadowModules {
		data, err := readRegular(ctx, filepath.Join(root, "checks", "proofs", module+".antt"), 4<<20)
		if err != nil {
			return nil, err
		}
		models[modelKey(module)] = digest(data)
	}
	return models, nil
}

// This sufficient disjointness test mirrors separated in Shadow.antt.
// In particular we do not use ports to separate ICMP matches.
func directlyApart(r, s rule) bool {
	if r.protocol != s.protocol {
		return true
	}
	for i := range r.bounds {
		a, b := r.bounds[i], s.bounds[i]
		if i < 2 {
			if a.end-a.lo == b.end-b.lo && a.lo != b.lo {
				return true
			}
		} else if r.protocol != "icmp" && (a.end <= b.lo || b.end <= a.lo) {
			return true
		}
	}
	return false
}

// This is the sufficient test from encloses in Shadow.antt. Bounds
// are half-open and ICMP has one canonical port pair.
func directlyCovered(r, s rule) bool {
	if r.protocol != s.protocol || r.bounds[0] != s.bounds[0] || r.bounds[1] != s.bounds[1] {
		return false
	}
	for k := 2; k < 4; k++ {
		if s.bounds[k].lo > r.bounds[k].lo || s.bounds[k].end < r.bounds[k].end {
			return false
		}
	}
	return true
}

// Charge a complete prefix scan per search. A nil row requires an
// individual proof at this position against the same ordered input.
func batchLabel(cost *work, prefix []rule, r rule) (object, string, error) {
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
		if b == nil {
			return nil, "", nil
		}
		corner := r.bounds.corner()
		for _, prior := range prefix {
			if prior.protocol == r.protocol && prior.bounds.contains(corner) {
				return nil, "", nil
			}
		}
		l := witness(r.protocol, corner, winners{})
		row := object{"index": i, "status": "PARTIAL", "witnesses": object{"blocked": barePacket(*b), "live": barePacket(l)}}
		return row, format("(mixed %s %s)", packetTerm(*b), packetTerm(l)), nil
	}
	return object{"index": i, "status": "NONE", "witnesses": object{}}, "clear", nil
}

func batchLabels(cost *work, rules []rule) ([]object, []string, error) {
	rows := make([]object, len(rules))
	terms := make([]string, len(rules))
	for i, r := range rules {
		row, term, err := batchLabel(cost, rules[:i], r)
		if err != nil {
			return nil, nil, err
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
	claim := format(`-- SPDX-License-Identifier: Apache-2.0
from Rattle.rattle_net_acl.specs use Rule
from Rattle.check_acl.crate.proofs.Shadow use Label, clear, mixed, hidden, Correct, certify_list
from std.Bool use true, false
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
`, ruleList(rules[:start]), ruleList(rules[start:end]), ruleList(rules[end:]), list(labels))
	link := format(`-- SPDX-License-Identifier: Apache-2.0
from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs
from Rattle.check_acl.crate.proofs.Shadow use Correct, append, count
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
pub position : count before ≡ %d
position = refl
pub length : count rules ≡ %d
length = refl
pub verified : Correct before rules after labels
verified = checked
`, original, start, len(labels))
	return proposal{object{}, claim, link, shadowModules[1:]}, nil
}

func checkedPositions(ctx context.Context, root string, data []byte, rules []rule, cost *work) ([]object, error) {
	if len(rules) == 0 {
		return []object{}, nil
	}
	models, err := shadowModels(ctx, root)
	if err != nil {
		return nil, err
	}
	rows, terms, err := batchLabels(cost, rules)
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
