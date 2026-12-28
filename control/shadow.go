// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"slices"
)

func ruleList(rules []rule) string {
	items := make([]string, 0, len(rules))
	for _, r := range rules {
		items = append(items, ruleTerm(r))
	}
	return list(items)
}
func overlapWitness(prefix []rule, target rule) *Witness {
	for _, r := range prefix {
		if r.protocol != target.protocol {
			continue
		}
		p := target.bounds.corner()
		for k, b := range r.bounds {
			p[k] = max(b.lo, p[k])
		}
		if target.bounds.contains(p) && r.bounds.contains(p) {
			w := witness(target.protocol, p, winners{})
			return &w
		}
	}
	return nil
}
func barePacket(p Witness) object {
	return object{"src": p.Src, "dst": p.Dst, "sport": p.Sport, "dport": p.Dport, "protocol": p.Protocol}
}
func shadowProof(ctx context.Context, data []byte, index, budget int) (proposal, error) {
	if e := validBudget(budget); e != nil {
		return proposal{}, e
	}
	all, e := parsePolicies(snapshot{current: data, candidate: []byte("[]")}, true)
	if e != nil {
		return proposal{}, e
	}
	rules := all[0]
	if index < 0 || index >= len(rules) {
		return proposal{}, errors.New("invalid rule index")
	}
	budget -= len(rules) + index
	if budget < 1 {
		return proposal{}, errors.New("budget exhausted")
	}
	target := rules[index]
	target.index = 0
	target.permit = true
	prefix := slices.Clone(rules[:index])
	for i := range prefix {
		prefix[i].permit = true
	}
	blocked := overlapWitness(prefix, target)
	g := policies{prefix, {target}}
	if blocked == nil {
		g[0] = g[1]
		g[4] = prefix
	}
	hits, trees, e := propose(ctx, g, budget, false)
	if e != nil {
		return proposal{}, e
	}
	status, claim := "NONE", "safe"
	details := object{}
	if blocked != nil {
		status = "FULL"
	}
	if len(hits) != 0 {
		live, ok := hits["unauthorized"]
		if !ok || len(hits) != 1 || blocked == nil {
			return proposal{}, errors.New("inconsistent shadow witness")
		}
		status, claim = "PARTIAL", "unauthorized_packet"
		details = object{"blocked": barePacket(*blocked), "live": barePacket(live)}
	}
	original, e := bindingRows(data)
	if e != nil {
		return proposal{}, e
	}
	link := format(`-- SPDX-License-Identifier: Apache-2.0
from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs
from Rattle.check_acl.crate.proofs.Shadow use
  Focus, original, without, count, Full, Partial, Clear, full_check, clear_check, removal
from Rattle.check_acl.crate.proofs.PacketSets use Equivalent
from Rattle.check_acl.crate.proofs.Certificate use %s
from Rattle.rattle_net_acl.specs use Packet, policy_ok
from std.Bool use true, false
from std.List use [], ◌∷◌
from std.Option use none, some
from std.Path use refl, ◌≡◌

abbrev pub submitted : Documents
submitted = record {
  current = %s;
  candidate = []; exceptions = []; management = []; forbidden = [];
}

abbrev pub selected : Focus
selected = record {
  prefix = %s;
  target = %s;
  suffix = %s;
}

pub bound : ReadAs submitted (record {
  current = original selected; candidate = []; exceptions = []; management = []; forbidden = [];
})
bound = (refl, refl)

pub position : count selected.prefix ≡ %d
position = refl
pub valid : policy_ok (original selected) ≡ true
valid = refl
`, claim, original, ruleList(rules[:index]), ruleTerm(rules[index]), ruleList(rules[index+1:]), index)
	switch status {
	case "FULL":
		link += `pub shadowed : Full selected
shadowed = full_check selected safe
pub removable : Equivalent (original selected) (without selected)
removable = removal selected valid shadowed
`
	case "NONE":
		link += "pub visible : Clear selected\nvisible = clear_check selected safe\n"
	default:
		link += format(`abbrev pub blocked : Packet
blocked = %s
pub live : unauthorized_packet ≡ %s
live = refl
pub mixed : Partial selected blocked unauthorized_packet
mixed = ((omega, omega, omega, omega, refl), refl, refl,
         (omega, omega, omega, omega, refl), refl, refl, refl)
`, packetTerm(*blocked), packetTerm(hits["unauthorized"]))
	}
	return proposal{object{"index": index, "status": status, "witnesses": details}, string(certificateTerm(g, hits, trees)), link, []string{"Input", "PacketSets", "Shadow"}}, nil
}

// CheckShadow proves a single rule's status and never edits the policy.
func CheckShadow(ctx context.Context, root, path string, index, budget int) (object, error) {
	data, e := readRegular(ctx, path, 1<<20)
	if e != nil {
		return nil, e
	}
	p, e := shadowProof(ctx, data, index, budget)
	if e != nil {
		return nil, e
	}
	return p.check(ctx, root, documents{"acl": data})
}
