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

// Every group is ordered and intersects this box. A covering rule makes
// later rules irrelevant only inside this subtree.
func (p *partition) visit(proto string, g policies, b box) (string, error) {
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
		upper, err := child(pivot, b[axis].end)
		if err != nil || len(p.hits) > 0 {
			return "", err
		}
		return fmt.Sprintf("(cut %s %d %s %s)", axes[axis], pivot-1, lower, upper), nil
	}
	if err := p.remember(proto, b.corner(), g.first()); err != nil || len(p.hits) > 0 {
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
	var trees [3]string
	n := all.size()
	if equiv {
		n -= len(all[3])
	}
	if n > 2*MaxRules+64 {
		return nil, trees, errors.New("certificate rule limit")
	}
	p := partition{work: work{ctx, budget}, all: all, hits: map[string]Witness{}}
	if err := p.probe(); err != nil {
		return nil, trees, err
	}
	for i, proto := range protocols {
		if len(p.hits) != 0 {
			return p.hits, [3]string{}, nil
		}
		group := all.selectRules(func(r *rule) bool { return r.protocol == proto })
		tree, err := p.visit(proto, group, domain(proto))
		if err != nil {
			return nil, [3]string{}, err
		}
		trees[i] = tree
	}
	return p.hits, trees, nil
}
