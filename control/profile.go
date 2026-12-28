// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
)

const trackingImports = profileImports + `from Rattle.check_acl.crate.proofs.Tracking use
  Snapshot, All, cover, initial, established_original, established_reply, related_original, related_reply, invalid
`
const trackingAssumptions = `{"existing":"include","expiry":"possible","helpers":[],"observation":"after-tracking","offload":"excluded","related":"icmp-errors","untracked":"excluded"}`

var trackingViews = []string{"new", "established_original", "established_reply", "related_original", "related_reply", "invalid"}

type forest struct {
	work
	leaves int
	all    groups
	v      inventory
	sample flow
	wins   [5]*entry
	bad    []string
}

func (p *forest) charge(n int) {
	if err := p.spend(n); err != nil {
		panic(invalidDocument(err.Error()))
	}
}
func (p *forest) visit(g groups, b region) string {
	if len(p.bad) > 0 {
		return ""
	}
	p.charge(g.cost())
	for k, rows := range g {
		for j, r := range rows {
			if r.bounds.covers(b) {
				g[k] = rows[:j+1]
				break
			}
		}
	}
	best := -1
	var ends []*big.Int
	for dim, x := range b {
		var cuts []*big.Int
		for _, rows := range g {
			for _, r := range rows {
				a := r.bounds[dim]
				for _, c := range []*big.Int{a.lo, a.end} {
					if x.lo.Cmp(c) < 0 && x.end.Cmp(c) > 0 {
						cuts = append(cuts, c)
					}
				}
			}
		}
		slices.SortFunc(cuts, (*big.Int).Cmp)
		cuts = slices.CompactFunc(cuts, func(a, b *big.Int) bool { return a.Cmp(b) == 0 })
		if len(cuts) > 0 && (best < 0 || len(cuts) < len(ends)) {
			best, ends = dim, cuts
		}
	}
	if best >= 0 {
		mid := ends[len(ends)/2]
		child := func(lo, end *big.Int) string {
			sub := g.filter(func(r entry) bool { x := r.bounds[best]; return x.lo.Cmp(end) < 0 && lo.Cmp(x.end) < 0 })
			cell := b
			cell[best] = span{lo, end}
			return p.visit(sub, cell)
		}
		a := child(b[best].lo, mid)
		z := child(mid, b[best].end)
		return format("(cut %s %s %s %s)", axes[best], last(mid), a, z)
	}
	p.leaves++
	require(p.leaves <= maxLeaves, "profile leaf limit")
	p.charge(p.all.cost())
	p.sample.point = b.corner()
	p.wins = p.all.lookup(p.v, p.sample)
	for k, rows := range g {
		r := p.wins[k]
		require((r == nil && len(rows) == 0) || (r != nil && len(rows) > 0 && r.index == rows[0].index), "profile replay mismatch")
	}
	p.bad = violations(p.wins)
	return "leaf"
}
func through(typ string, terms []string) string {
	s := format("(begin (%s) %s)", typ, terms[0])
	for i, t := range terms[1:] {
		s = format("(extend (%s) %d %s %s)", typ, i, s, t)
	}
	return s
}
func (p *forest) certify(name, pre string) string {
	var out strings.Builder
	var rows []string
	size := len(p.v.links) + 2
	for i := 0; i < size; i++ {
		var cells []string
		for o := 0; o < size; o++ {
			key := format("%sat_%d_%d", pre, i, o)
			cells = append(cells, key)
			fmt := format("%s : Cell %s %d %d\n%s = cell %s %d %d", key, name, i, o, key, name, i, o)
			out.WriteString(fmt)
			for _, f := range []int{4, 6} {
				trees := [3]string{"leaf", "leaf", "leaf"}
				if i+o != 0 {
					for k, proto := range protocolsFor(f) {
						p.charge(p.all.cost())
						p.sample = flow{i: i, o: o, f: f, proto: proto}
						sub := p.all.filter(func(r entry) bool { return r.family == f && r.proto == proto && r.applies(p.v, i, o) })
						width, port := 32, 16
						if f == 6 {
							width = 128
						}
						if k == 2 {
							port = 0
						}
						ip, pt := span{num(0), pow(width)}, span{num(0), pow(port)}
						trees[k] = p.visit(sub, region{ip, ip, pt, pt})
						if len(p.bad) > 0 {
							return p.refute(name, false)
						}
					}
				}
				out.WriteString(format(" (record { tcp = %s; udp = %s; icmp = %s })", trees[0], trees[1], trees[2]))
			}
			out.WriteString(" refl refl\n")
		}
		row := format("%srow_%d", pre, i)
		rows = append(rows, row)
		out.WriteString(format("%s : Row %s %d\n%s = %s\n", row, name, i, row, through(format("Cell %s %d", name, i), cells)))
	}
	out.WriteString(format("pub %ssafe : Preserved %s\n%ssafe = (certify %s refl %s).1\n", pre, name, pre, name, through("Row "+name, rows)))
	return out.String()
}
func (p *forest) violations() object {
	out := object{}
	f := p.sample
	for _, name := range p.bad {
		out[name] = object{"direction": directions[path(f.i, f.o)], "iif": p.v.label(f.i), "oif": p.v.label(f.o), "family": f.f, "protocol": f.proto, "src": asAddr(f.f, f.point[0]).String(), "dst": asAddr(f.f, f.point[1]).String(), "sport": f.point[2].Uint64(), "dport": f.point[3].Uint64(), "previous": winDecision(p.wins[0]), "candidate": winDecision(p.wins[1])}
	}
	return out
}
func (p *forest) refute(key string, binding bool) string {
	f := p.sample
	out := format("abbrev pub witness : Header\nwitness = %s\nabbrev pub context : Context\ncontext = pair %d %d\n", f.header(), f.i, f.o)
	if binding {
		out = format("pub selected : context ≡ pair %d %d\nselected = refl\npub point : witness ≡ %s\npoint = refl\n", f.i, f.o, f.header())
	}
	eq := func(field, suffix, value string) {
		if binding {
			suffix = "bound"
		}
		k := field + "_" + suffix
		out += format("pub %s : (audit %s context witness.family witness.packet).%s ≡ %s\n%s = refl\n", k, key, field, value, k)
	}
	for _, kind := range p.bad {
		eq(kind, "found", "true")
	}
	for i, side := range []string{"previous", "candidate"} {
		eq(side, "decision", decisionProof(winDecision(p.wins[i])))
	}
	if !binding {
		out += format("pub unsafe : Preserved %s → ⊥\nunsafe = refute %s witness context refl refl refl\n", key, key)
	}
	return out
}
func sameJSON(a, b any) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && string(x) == string(y)
}
func (p *forest) replay(data []byte, d documents) {
	p.charge(p.all.cost())
	m := fields(document(data), "schema status input_sha256 violations", "certificate binding coverage_sha256 network_sha256 interfaces_sha256 profile_sha256")
	require(m["schema"] == "dual-stack/v1" && m["status"] == "FAIL" && sameJSON(m["input_sha256"], d.hashes()), "stale report")
	for _, key := range []string{"certificate", "binding"} {
		if v, ok := m[key]; ok {
			str(v)
		}
	}
	hits, ok := m["violations"].(object)
	require(ok && len(hits) > 0, "missing witness")
	for _, raw := range hits {
		x := fields(raw, "direction family iif oif protocol src dst sport dport previous candidate")
		f := parseFlow(p.v, object{"iif": x["iif"], "oif": x["oif"], "src": x["src"], "dst": x["dst"], "protocol": x["protocol"], "sport": x["sport"], "dport": x["dport"], "expected": "drop"})
		p.sample = f
		p.wins = p.all.lookup(p.v, f)
		p.bad = violations(p.wins)
		require(sameJSON(p.violations(), hits), "witness does not replay")
	}
}

func trackingDoc(d documents, v inventory, views []groups, name string) string {
	var lines, terms []string
	for i, k := range trackingViews {
		key := name + "_" + k
		lines = append(lines, views[i].policy(v, key), format("pub valid_%s : valid %s ≡ true\nvalid_%s = refl", key, key, key))
		terms = append(terms, "on_"+k+" = "+key)
	}
	return strings.Join(lines, "\n") + format("\nabbrev pub %s_hashes : List String\n%s_hashes = %s\nabbrev pub %s : Snapshot\n%s = record { %s }\n", name, name, d.hashList("current", "candidate", "operator"), name, name, strings.Join(terms, "; "))
}
func profileProposal(ctx context.Context, d documents, tracking bool, budget int, replay []byte) proposal {
	v, views := networkPolicies(d, tracking)
	v2, copyViews := networkPolicies(d, tracking)
	require(budget >= len(views), "insufficient budget")
	claim := profileImports + views[0].policy(v, "policy") + "pub well_formed : valid policy ≡ true\nwell_formed = refl\n"
	deps := []string{"Network", "Interfaces", "Profile"}
	info := object{"schema": "dual-stack/v1", "status": "PASS", "violations": object{}}
	if tracking {
		deps = append(deps, "Tracking")
		claim = trackingImports + trackingDoc(d, v, views, "snapshot")
		info["schema"] = "tracking/v1"
		info["view"] = nil
	}
	var certs, keys []string
	var link string
	for h, all := range views {
		p := forest{work: work{ctx, budget / len(views)}, all: all, v: v}
		key, pre := "policy", ""
		if tracking {
			key = "snapshot_" + trackingViews[h]
			pre = key + "_"
		}
		var body string
		if replay != nil {
			p.replay(replay, d)
			body = p.refute(key, false)
		} else {
			body = p.certify(key, pre)
		}
		bad := len(p.bad) > 0
		if bad {
			info["status"] = "FAIL"
			info["violations"] = p.violations()
		}
		if !tracking {
			claim += body
			symbols := "safe"
			if bad {
				symbols = "unsafe, context, witness"
			}
			link = profileImports + "from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, " + symbols + "\n" + copyViews[0].policy(v2, "submitted") + equalities("submitted", "policy", "", "_links", "_zones")
			if bad {
				link += p.refute("submitted", true) + "pub rejected : Preserved submitted → ⊥\nrejected = unsafe\n"
			} else {
				link += "pub accepted : Preserved submitted\naccepted = safe\n"
			}
			break
		}
		if bad {
			view := trackingViews[h]
			info["view"] = view
			tag := view
			if view == "new" {
				tag = "initial"
			}
			claim += body + "pub rejected : All snapshot → ⊥\nrejected proof = unsafe (proof " + tag + ")\n"
			link = p.refute("submitted_"+view, true) + "pub refused : All submitted → ⊥\nrefused = rejected\n"
			break
		}
		certs = append(certs, body)
		keys = append(keys, pre+"safe")
	}
	if tracking {
		symbols := "rejected, context, witness"
		if info["view"] == nil {
			claim += strings.Join(certs, "") + "pub preserved : All snapshot\npreserved = cover snapshot " + strings.Join(keys, " ") + "\n"
			symbols = "preserved"
			link = "pub approved : All submitted\napproved = preserved\n"
		}
		link = trackingImports + "from Rattle.check_acl.crate.proofs.Certificate use snapshot, snapshot_hashes, snapshot_new_links, snapshot_new_zones, " + symbols + "\n" + trackingDoc(d, v2, copyViews, "submitted") + equalities("submitted", "snapshot", "", "_hashes", "_new_links", "_new_zones") + link
	}
	return proposal{info, claim, link, deps}
}
