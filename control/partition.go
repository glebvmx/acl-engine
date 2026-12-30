// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"fmt"
)

const maxLeaves = 2048

var axes = [...]string{"source", "destination", "source_port", "destination_port"}

type partition struct {
	work
	all    policies
	hits   map[string]Witness
	leaves int
	meter  *traversalMeter
	totals *volumes
	shadow bool
}

func (p *partition) remember(proto string, at point, w winners) error {
	for i, bad := range w.violations() {
		if bad {
			if _, ok := p.hits[reasons[i]]; ok {
				continue
			}
			if err := w.replay(p.all, proto, at); err != nil {
				return err
			}
			p.hits[reasons[i]] = witness(proto, at, w)
		}
	}
	return nil
}

// Probes can refute a proposal but never establish preservation.
func (p *partition) probe() error {
	type key struct {
		protocol string
		at       point
	}
	seen := map[key]bool{}
	left := p.left / 8
	cost := len(p.all) + p.all.size()
	for _, i := range []int{4, 3, 1} {
		if i == 1 && len(p.hits) > 0 {
			break
		}
		for _, r := range p.all[i] {
			if left < cost {
				return nil
			}
			k := key{r.protocol, r.bounds.corner()}
			if !r.permit || seen[k] {
				continue
			}
			seen[k] = true
			if p.meter != nil {
				// The map only grows during this phase and dies before traversal.
				p.meter.probe = len(seen) * (slotBytes[key]() + slotBytes[bool]())
			}
			left -= cost
			if err := p.spend(cost); err != nil {
				return err
			}
			if err := p.remember(k.protocol, k.at, p.all.classify(k.protocol, k.at)); err != nil {
				return err
			}
		}
	}
	return nil
}
func covers(b, cell box) bool {
	for i, v := range b {
		if v.lo > cell[i].lo || v.end < cell[i].end {
			return false
		}
	}
	return true
}

// Every cut owns a formatted string. All leaves share the constant literal.
func treeBytes(tree string) int {
	if tree == "leaf" {
		return 0
	}
	return len(tree)
}

// Every group is ordered and intersects this box. A covering rule makes
// later rules irrelevant only inside this subtree.
func (p *partition) visit(proto string, g policies, b box) (string, error) {
	m := p.meter
	if m != nil {
		defer m.release(m.retainRules(g))
	}
	if err := p.spend(len(g) + g.size()); err != nil {
		return "", err
	}
	for i, list := range g {
		for j, r := range list {
			if covers(r.bounds, b) {
				g[i] = list[:j+1]
				break
			}
		}
	}
	axis, cross, count := -1, 0, 0
	var pivot uint64
	for dim, span := range b {
		list := cuts(g, span, dim)
		if m != nil {
			// Only the scalar pivot survives examination of this axis.
			m.peak = max(m.peak, m.live+cap(list)*slotBytes[uint64]())
		}
		if len(list) == 0 {
			continue
		}
		mid := list[len(list)/2]
		n := 0
		for _, group := range g {
			for _, r := range group {
				v := r.bounds[dim]
				if v.lo < mid && mid < v.end {
					n++
				}
			}
		}
		if axis < 0 || n < cross || n == cross && len(list) < count {
			axis, cross, count, pivot = dim, n, len(list), mid
		}
	}
	if axis >= 0 {
		child := func(lo, end uint64) (string, error) {
			sub := g.selectRules(func(r *rule) bool { v := r.bounds[axis]; return v.lo < end && lo < v.end })
			cell := b
			cell[axis] = interval{lo, end}
			return p.visit(proto, sub, cell)
		}
		lower, err := child(b[axis].lo, pivot)
		if err != nil || len(p.hits) > 0 {
			return "", err
		}
		if m != nil {
			m.retain(treeBytes(lower))
			defer m.release(treeBytes(lower))
		}
		upper, err := child(pivot, b[axis].end)
		if err != nil || len(p.hits) > 0 {
			return "", err
		}
		tree := fmt.Sprintf("(cut %s %d %s %s)", axes[axis], pivot-1, lower, upper)
		if m != nil {
			// Both children overlap the new string at the join.
			m.peak = max(m.peak, m.live+treeBytes(upper)+len(tree))
		}
		return tree, nil
	}
	if p.totals != nil {
		p.totals.add(b, g.first())
	} else if err := p.remember(proto, b.corner(), g.first()); err != nil || len(p.hits) > 0 {
		return "", err
	}
	if err := p.spend(len(p.all) + p.all.size()); err != nil {
		return "", err
	}
	p.leaves++
	if p.leaves > maxLeaves {
		return "", errors.New("certificate leaf limit")
	}
	return "leaf", nil
}
func propose(ctx context.Context, all policies, budget int, equiv bool) (map[string]Witness, [3]string, error) {
	return proposeTracked(ctx, all, budget, equiv, nil)
}

func proposeTracked(ctx context.Context, all policies, budget int, equiv bool, m *traversalMeter) (map[string]Witness, [3]string, error) {
	p := partition{work: work{ctx, budget}, all: all, meter: m}
	return p.propose(equiv)
}

func (p *partition) propose(equiv bool) (map[string]Witness, [3]string, error) {
	all, m, budget := p.all, p.meter, p.left
	var trees [3]string
	n := all.size()
	if equiv {
		n -= len(all[3])
	}
	if n > 2*MaxRules+64 {
		return nil, trees, errors.New("certificate rule limit")
	}
	p.hits = map[string]Witness{}
	if m != nil {
		defer func() {
			m.spent = budget - p.left
			for _, tree := range trees {
				m.release(treeBytes(tree))
			}
		}()
	}
	if err := p.probe(); err != nil {
		return nil, trees, err
	}
	if len(p.hits) != 0 {
		return p.hits, [3]string{}, nil
	}
	for i, proto := range protocols {
		group := all.selectRules(func(r *rule) bool { return r.protocol == proto })
		// A shadow proof may omit cuts after a complete axis cover in
		// the earlier rules. The certificate still checks the entire prefix.
		if p.shadow {
			group[0] = shadowAxisPrefix(group[0], domain(proto))
		}
		tree, err := p.visit(proto, group, domain(proto))
		if err != nil {
			return nil, [3]string{}, err
		}
		// Even a witness on the final protocol discards all earlier trees.
		if len(p.hits) != 0 {
			return p.hits, [3]string{}, nil
		}
		trees[i] = tree
		if m != nil {
			// Keep earlier protocols while building the remaining trees.
			m.retain(treeBytes(tree))
		}
	}
	return p.hits, trees, nil
}
