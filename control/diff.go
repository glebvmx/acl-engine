// SPDX-License-Identifier: Apache-2.0

package control

import (
	"cmp"
	"context"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"sort"
)

type Decision struct {
	Action string `json:"action"`
	Index  *int   `json:"index"`
}
type Witness struct {
	Candidate Decision `json:"candidate"`
	Dport     uint16   `json:"dport"`
	Dst       string   `json:"dst"`
	Previous  Decision `json:"previous"`
	Protocol  string   `json:"protocol"`
	Sport     uint16   `json:"sport"`
	Src       string   `json:"src"`
}

func decision(r *rule) Decision {
	d := Decision{Action: "deny"}
	if r != nil {
		idx := r.index
		d.Index = &idx
		if r.permit {
			d.Action = "permit"
		}
	}
	return d
}
func witness(proto string, p point, w winners) Witness {
	return Witness{Src: address(p[0]), Dst: address(p[1]), Protocol: proto, Sport: uint16(p[2]), Dport: uint16(p[3]), Previous: decision(w[0]), Candidate: decision(w[1])}
}

type Shadow struct {
	Index int    `json:"index"`
	Kind  string `json:"shadow"`
}

// Diff is diagnostic. It cannot be converted to an Approval.
// Cells counts visited regions after excluding unreachable rule boundaries.
type Diff struct {
	Cells      int                `json:"cells"`
	Equivalent bool               `json:"equivalent"`
	Added      string             `json:"added"`
	Removed    string             `json:"removed"`
	Changes    map[string]Witness `json:"changes"`
	Violations map[string]Witness `json:"violations"`
	Shadowing  []Shadow           `json:"candidate_shadowing"`
}

type work struct {
	ctx  context.Context
	left int
}

// A traversalMeter is optional, private to one run and never part of a
// decision. Count live partition buffers, independently of allocator behavior.
// Probe payload and retained results are reported separately in storage_test.go.
type traversalMeter struct {
	live, peak, probe, spent int
}

func slotBytes[T any]() int { return int(reflect.TypeFor[T]().Size()) }

func (m *traversalMeter) retain(n int) {
	m.live += n
	m.peak = max(m.peak, m.live)
}

func (m *traversalMeter) release(n int) { m.live -= n }

// selectRules creates independent backing arrays. A covering-rule prefix
// still shares its array with the group that entered this frame.
func (m *traversalMeter) retainRules(g policies) int {
	n := 0
	for _, list := range g {
		n += cap(list) * slotBytes[rule]()
	}
	m.retain(n)
	return n
}

func (w *work) spend(n int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if n > w.left {
		return errors.New("budget exhausted")
	}
	w.left -= n
	return nil
}
func cuts(g policies, b interval, dim int) []uint64 {
	var list []uint64
	for _, group := range g {
		for _, r := range group {
			v := r.bounds[dim]
			if b.lo < v.lo && v.lo < b.end {
				list = append(list, v.lo)
			}
			if b.lo < v.end && v.end < b.end {
				list = append(list, v.end)
			}
		}
	}
	slices.Sort(list)
	return slices.Compact(list)
}
func (b box) volume() *big.Int {
	v := big.NewInt(1)
	for _, axis := range b {
		v.Mul(v, new(big.Int).SetUint64(axis.end-axis.lo))
	}
	return v
}
func validBudget(b int) error {
	if b < 1 || b > MaxBudget {
		return errors.New("verification budget must be in 1..10000000")
	}
	return nil
}
func (w winners) replay(all policies, proto string, at point) error {
	actual := all.classify(proto, at)
	for i, r := range w {
		if (r == nil) != (actual[i] == nil) || r != nil && *r != *actual[i] {
			return errors.New("witness replay mismatch")
		}
	}
	return nil
}

// Compare enumerates exact disjoint IPv4 cells. On failure the zero Diff
// carries no partial counts, decisions or witnesses.
func Compare(ctx context.Context, files Files, budget int) (Diff, error) {
	engine, err := NewEngine(ctx, files, budget)
	if err != nil {
		return Diff{}, err
	}
	return engine.Compare(ctx)
}
func compare(ctx context.Context, all policies, budget int) (Diff, error) {
	return compareTracked(ctx, all, budget, nil)
}

func compareTracked(ctx context.Context, all policies, budget int, m *traversalMeter) (Diff, error) {
	return compareCells(ctx, all, budget, m, nil)
}

const (
	shadowRectangleLimit = 32
	shadowSplitLimit     = 63
)

// Prefer a complete one-axis cover, then a bounded two-axis cover.
// Only TCP and UDP can need a search over more than two axes.
func shadowAxisPrefix(rules []rule, bounds box) []rule {
	var positions []int
	// Sort only the positions of rules spanning the cell on every other
	// axis. Coverage grows monotonically with prefix length.
	lastCover := func(group []rule, cell box, axis int) int {
		positions = positions[:0]
		for i, r := range group {
			b := r.bounds
			b[axis] = cell[axis]
			if covers(b, cell) {
				positions = append(positions, i)
			}
		}
		if len(positions) == 0 {
			return len(group)
		}
		slices.SortFunc(positions, func(i, j int) int {
			return cmp.Compare(group[i].bounds[axis].lo, group[j].bounds[axis].lo)
		})
		return sort.Search(len(group), func(last int) bool {
			end := cell[axis].lo
			for _, i := range positions {
				if i > last {
					continue
				}
				part := group[i].bounds[axis]
				if part.lo > end {
					return false
				}
				end = max(end, part.end)
			}
			return end == cell[axis].end
		})
	}
	complete := false
	for axis := range bounds {
		if last := lastCover(rules, bounds, axis); last < len(rules) {
			complete = true
			rules = rules[:last+1]
		}
	}
	if complete || len(rules) < 4 {
		return rules
	}
	// Try each pair once. ICMP has only the two address axes. At most
	// 65 bands on the first axis need a full cover on the second axis.
	// The latest of their first complete prefixes covers all bands.
	dimensions := len(bounds)
	if bounds[2].end == 1 {
		dimensions = 2
	}
	probe := rules[:min(len(rules)-1, shadowRectangleLimit)]
	for first := 0; first < dimensions-1; first++ {
		ends := cuts(policies{probe}, bounds[first], first)
		if len(ends) == 0 {
			continue
		}
		ends = append(ends, bounds[first].end)
		for second := first + 1; second < dimensions; second++ {
			cell, last := bounds, 0
			for _, end := range ends {
				cell[first].end = end
				last = max(last, lastCover(probe, cell, second))
				if last == len(probe) {
					break
				}
				cell[first].lo = end
			}
			if last < len(probe) && last+1 < len(rules) {
				rules = rules[:last+1]
			}
		}
	}
	// A successful pair has already shortened the list to fit the probe.
	if dimensions == 4 && len(rules) > len(probe) {
		if n := shadowVolumePrefix(probe, bounds); n > 0 {
			return rules[:n]
		}
	}
	return rules
}

// The first winner at the lower corner must be retained. It either
// covers the whole cell or has an upper edge strictly inside it.
// Share 63 splits across both branches, at most 127 visits of 32 rules.
// A gap or an exhausted probe leaves the full traversal intact.
func shadowVolumePrefix(probe []rule, bounds box) int {
	left, prefix := shadowSplitLimit, 0
	var covered func(box) bool
	covered = func(cell box) bool {
		corner := cell.corner()
		for i, r := range probe {
			if !r.bounds.contains(corner) {
				continue
			}
			for axis, span := range r.bounds {
				if span.end >= cell[axis].end {
					continue
				}
				if left == 0 {
					return false
				}
				left--
				lower := cell
				lower[axis].end = span.end
				cell[axis].lo = span.end
				return covered(lower) && covered(cell)
			}
			prefix = max(prefix, i+1)
			return true
		}
		return false
	}
	if !covered(bounds) {
		return 0
	}
	return prefix
}

// A complete prefix fixes the first match independently in each ACL.
// Keep the original indices and leave all five inputs intact for replay,
// shadow volumes and the charge for scanning every rule.
func visibleRules(all policies, proto string) policies {
	bounds := domain(proto)
	var active policies
	for i, rules := range all {
		var group []rule
		for _, r := range rules {
			if r.protocol != proto {
				continue
			}
			group = append(group, r)
			if r.bounds == bounds {
				break
			}
		}
		if len(group) > 1 {
			group = shadowAxisPrefix(group, bounds)
		}
		active[i] = group
	}
	return active
}

// Only the whole-list shadow checker asks for a candidate packet per
// winning rule. Keep the first cell in deterministic traversal order.
func compareCells(ctx context.Context, all policies, budget int, m *traversalMeter, live []point) (Diff, error) {
	return sweepCells(ctx, all, budget, m, live, visibleRules)
}

func sweepCells(ctx context.Context, all policies, budget int, m *traversalMeter, live []point, selectProtocol func(policies, string) policies) (Diff, error) {
	cost := work{ctx, budget}
	if m != nil {
		defer func() { m.spent = budget - cost.left }()
	}
	out := Diff{Changes: map[string]Witness{}, Violations: map[string]Witness{}, Shadowing: []Shadow{}}
	var total, covered, added, removed big.Int
	effective := make([]big.Int, len(all[1]))
	for _, proto := range protocols {
		bounds := domain(proto)
		total.Add(&total, bounds.volume())
		if err := cost.spend(1 + all.size()); err != nil {
			return Diff{}, err
		}
		active := selectProtocol(all, proto)
		var visit func(policies, box, int) error
		visit = func(g policies, b box, dim int) error {
			if m != nil {
				defer m.release(m.retainRules(g))
			}
			if dim < 4 {
				fee := 1 + g.size()
				if err := cost.spend(fee); err != nil {
					return err
				}
				ends := append(cuts(g, b[dim], dim), b[dim].end)
				if m != nil {
					n := cap(ends) * slotBytes[uint64]()
					m.retain(n)
					defer m.release(n)
				}
				lo := b[dim].lo
				for _, end := range ends {
					if err := cost.spend(fee); err != nil {
						return err
					}
					sub := g.selectRules(func(r *rule) bool { x := r.bounds[dim]; return x.lo <= lo && lo < x.end })
					b[dim] = interval{lo, end}
					if err := visit(sub, b, dim+1); err != nil {
						return err
					}
					lo = end
				}
				return nil
			}
			out.Cells++
			vol := b.volume()
			covered.Add(&covered, vol)
			w := g.first()
			if r := w[1]; r != nil {
				if live != nil && effective[r.index].Sign() == 0 {
					live[r.index] = b.corner()
				}
				effective[r.index].Add(&effective[r.index], vol)
			}
			record := func(m map[string]Witness, key string) error {
				if _, exists := m[key]; exists {
					return nil
				}
				if err := w.replay(all, proto, b.corner()); err != nil {
					return err
				}
				m[key] = witness(proto, b.corner(), w)
				return nil
			}
			if allows(w[0]) != allows(w[1]) {
				dir := "removed"
				amount := &removed
				if allows(w[1]) {
					dir = "added"
					amount = &added
				}
				amount.Add(amount, vol)
				if err := record(out.Changes, dir); err != nil {
					return err
				}
			}
			for i, bad := range w.violations() {
				if bad {
					if err := record(out.Violations, reasons[i]); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := visit(active, bounds, 0); err != nil {
			return Diff{}, err
		}
	}
	if total.Cmp(&covered) != 0 {
		return Diff{}, errors.New("incomplete coverage")
	}
	for i, r := range all[1] {
		if effective[i].Cmp(r.bounds.volume()) != 0 {
			kind := "partial"
			if effective[i].Sign() == 0 {
				kind = "full"
			}
			out.Shadowing = append(out.Shadowing, Shadow{i, kind})
		}
	}
	out.Equivalent = len(out.Changes) == 0
	out.Added = added.String()
	out.Removed = removed.String()
	if err := ctx.Err(); err != nil {
		return Diff{}, err
	}
	return out, nil
}
