// SPDX-License-Identifier: Apache-2.0

package control

import (
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const profileImports = `-- SPDX-License-Identifier: Apache-2.0
from Prim.Native.String use String
from Rattle.check_acl.crate.proofs.Profile use
  Entry, Policy, valid, audit, Row, Cell, Through, begin, extend, cell, certify, refute, Preserved
from Rattle.check_acl.crate.proofs.Network use Header, Predicate
from Rattle.check_acl.crate.proofs.Interfaces use Context, Guard, pair, any_side, no_side, other, named, in_zone
from Rattle.check_acl.crate.proofs.Coverage use cut, leaf, source, destination, source_port, destination_port
from std.Path use refl, ◌≡◌
from std.Bool use true, false
from std.List use List, [], ◌∷◌
from std.Option use none, some
`

var linkName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}$`)
var directions = []string{"any", "input", "forward", "output"}
var stackNumbers = map[string]int{"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}

func protocolsFor(f int) []string {
	if f == 4 {
		return []string{"tcp", "udp", "icmp"}
	}
	require(f == 6, "invalid family")
	return []string{"tcp", "udp", "icmpv6"}
}
func path(i, o int) int {
	if i == 0 {
		if o == 0 {
			return 0
		}
		return 3
	}
	if o == 0 {
		return 1
	}
	return 2
}

type inventory struct {
	links, zones []string
	assignment   []int
}

func inventoryOf(v any) inventory {
	var inv inventory
	m, ok := v.(object)
	require(ok && len(m) <= 12, "invalid inventory")
	for key, val := range m {
		require(linkName.MatchString(key) && linkName.MatchString(str(val)), "invalid interface or zone")
		inv.links = append(inv.links, key)
		inv.zones = append(inv.zones, str(val))
	}
	slices.Sort(inv.links)
	slices.Sort(inv.zones)
	inv.zones = slices.Compact(inv.zones)
	for _, key := range inv.links {
		inv.assignment = append(inv.assignment, slices.Index(inv.zones, str(m[key]))+2)
	}
	return inv
}

// Project the validated operator map again without inventoryOf. The two
// normalized policies can agree on a wrong name or zone number. Slots 0
// and 1 are reserved for absent and other, respectively.
func sourceInventory(links object) inventory {
	var names, zones []string
	ids := make(map[string]int)
	for name, zone := range links {
		names = append(names, name)
		ids[str(zone)] = 0
	}
	for zone := range ids {
		zones = append(zones, zone)
	}
	slices.Sort(names)
	slices.Sort(zones)
	for i, zone := range zones {
		ids[zone] = i + 2
	}
	var assignment []int
	for _, name := range names {
		assignment = append(assignment, ids[str(links[name])])
	}
	return inventory{names, zones, assignment}
}

func bindInventory(links object, tracking bool) string {
	v := sourceInventory(links)
	for i, name := range v.links {
		v.links[i] = strconv.Quote(name)
	}
	for i, zone := range v.zones {
		v.zones[i] = strconv.Quote(zone)
	}
	var out strings.Builder
	check := func(name, field, term string) {
		out.WriteString(format("pub inventory_%s : %s ≡ %s\ninventory_%s = refl\n", name, field, term, name))
	}
	// A tracking snapshot shares its name tables but each view carries
	// a separate numeric map, including views unused by a counterexample.
	key := "submitted"
	if tracking {
		key = "submitted_new"
	}
	check("links", key+"_links", list(v.links))
	check("zones", key+"_zones", list(v.zones))
	term := intsTerm(v.assignment)
	if tracking {
		for _, view := range trackingViews {
			check(view, "submitted.on_"+view+".zones", term)
		}
	} else {
		check("assignment", "submitted.zones", term)
	}
	return out.String()
}

const entryProjection = `abbrev entry_guards : List Entry → List Guard
entry_guards [] = []
entry_guards (r ∷ rs) = r.guard ∷ entry_guards rs
abbrev entry_predicates : List Entry → List Predicate
entry_predicates [] = []
entry_predicates (r ∷ rs) = r.predicate ∷ entry_predicates rs
`

// Read validated CIDRs and inclusive endpoints without using entry.term,
// the classifier's half-open spans or its protocol table.
func sourcePredicate(m object) string {
	block := func(key string) (*big.Int, int, int) {
		text, width, ok := strings.Cut(str(m[key]), "/")
		addr := parseAddr(text)
		bits, err := strconv.Atoi(width)
		require(ok && err == nil && bits >= 0 && bits <= addr.BitLen(), "invalid predicate prefix")
		n := new(big.Int).SetBytes(addr.AsSlice())
		shift := uint(addr.BitLen() - bits)
		n.Rsh(n, shift)
		return n.Lsh(n, shift), bits, addr.BitLen()
	}
	src, sp, width := block("src")
	dst, dp, other := block("dst")
	require(width == other, "predicate family mismatch")
	f := 6
	if width == 32 {
		f = 4
	}
	proto := [...]int{6, 17, 1, 58}[pick(m["protocol"], "tcp", "udp", "icmp", "icmpv6")]
	ports := func(key string) (int, int) {
		if proto == 1 || proto == 58 {
			return 0, 65535
		}
		pair := array(m[key])
		require(len(pair) == 2, "invalid predicate port range")
		lo := integer(pair[0], 0, 65535)
		return lo, integer(pair[1], lo, 65535)
	}
	sl, sh := ports("sport")
	dl, dh := ports("dport")
	return format("record { family = %d; rule = record { src = %s; src_prefix = %d; dst = %s; dst_prefix = %d; protocol = %d; sport_lo = %d; sport_hi = %d; dport_lo = %d; dport_hi = %d; permit = %t } }",
		f, src, sp, dst, dp, proto, sl, sh, dl, dh, str(m["action"]) == "permit")
}

func sourceGuard(v inventory, m object) string {
	side := func(expr string) string {
		switch expr {
		case "*":
			return "any_side"
		case "absent":
			return "no_side"
		case "other":
			return "other"
		}
		label, negative := strings.CutPrefix(expr, "!")
		if name, ok := strings.CutPrefix(label, "name:"); ok {
			return format("named %d %t", 2+pick(name, v.links...), negative)
		}
		zone, ok := strings.CutPrefix(label, "zone:")
		require(ok, "invalid guard selector")
		return format("in_zone %d %t", 2+pick(zone, v.zones...), negative)
	}
	dir := pick(opt(m, "direction", "any"), "any", "input", "forward", "output")
	return format("record { path = %d; ingress = %s; egress = %s }",
		dir, side(opt(m, "iif", "*")), side(opt(m, "oif", "*")))
}

// Preserve order and multiplicity in both projections, including skipped
// rules. Neither list depends on parseEntry or the serialized claim.
func bindEntries(v inventory, key, field string, rows []any) string {
	var guards, predicates []string
	for _, row := range rows {
		m := row.(object)
		guards = append(guards, sourceGuard(v, m))
		predicates = append(predicates, sourcePredicate(m))
	}
	return format("pub guards_%s : entry_guards %s ≡ %s\nguards_%s = refl\n", key, field, list(guards), key) +
		format("pub predicates_%s : entry_predicates %s ≡ %s\npredicates_%s = refl\n", key, field, list(predicates), key)
}

func bindPolicyInputs(v inventory, d documents, tracking bool) string {
	op := document(d["operator"]).(object)
	var out strings.Builder
	out.WriteString(bindInventory(op["interfaces"].(object), tracking))
	out.WriteString(entryProjection)
	for _, key := range names {
		rows := op[key]
		if key == "current" || key == "candidate" {
			rows = document(d[key])
		}
		if !tracking {
			out.WriteString(bindEntries(v, key, "submitted."+key, array(rows)))
			continue
		}
		for _, view := range trackingViews {
			out.WriteString(bindEntries(v, view+"_"+key, "submitted.on_"+view+"."+key, array(rows.(object)[view])))
		}
	}
	return out.String()
}

func (v inventory) label(i int) string {
	if i == 0 {
		return "absent"
	}
	if i == 1 {
		return "other"
	}
	return "name:" + v.links[i-2]
}
func (v inventory) id(label string) int {
	for i := 0; i < len(v.links)+2; i++ {
		if v.label(i) == label {
			return i
		}
	}
	panic(invalidDocument("unknown interface label"))
}

type selector struct {
	kind     string
	id       int
	negative bool
}

func (v inventory) selector(expr string) selector {
	switch expr {
	case "*":
		return selector{kind: "any_side"}
	case "absent":
		return selector{kind: "no_side"}
	case "other":
		return selector{kind: "other"}
	}
	k, value, _ := strings.Cut(strings.TrimPrefix(expr, "!"), ":")
	require(k == "name" || k == "zone", "invalid selector")
	kind, options := "named", v.links
	if k == "zone" {
		kind, options = "in_zone", v.zones
	}
	id := slices.Index(options, value)
	require(id >= 0, "unknown name or zone")
	return selector{kind, id + 2, strings.HasPrefix(expr, "!")}
}
func (s selector) term() string {
	if s.id == 0 {
		return s.kind
	}
	return format("%s %d %t", s.kind, s.id, s.negative)
}
func (s selector) matches(v inventory, i int) bool {
	switch s.kind {
	case "any_side":
		return true
	case "no_side":
		return i == 0
	case "other":
		return i == 1
	}
	if i == 0 {
		return false
	}
	if s.kind == "in_zone" && i >= 2 {
		i = v.assignment[i-2]
	}
	return (s.id == i) != s.negative
}

type span struct{ lo, end *big.Int }
type region [4]span
type coords [4]*big.Int

func num(n int) *big.Int               { return big.NewInt(int64(n)) }
func pow(width int) *big.Int           { return new(big.Int).Lsh(num(1), uint(width)) }
func last(n *big.Int) *big.Int         { return new(big.Int).Sub(n, num(1)) }
func addrNumber(a netip.Addr) *big.Int { return new(big.Int).SetBytes(a.AsSlice()) }
func asAddr(f int, n *big.Int) netip.Addr {
	if f == 4 {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], uint32(n.Uint64()))
		return netip.AddrFrom4(buf)
	}
	var buf [16]byte
	n.FillBytes(buf[:])
	return netip.AddrFrom16(buf)
}
func family(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}
func parseAddr(v any) netip.Addr {
	a, e := netip.ParseAddr(str(v))
	require(e == nil && a.Zone() == "", "invalid address")
	return a
}
func prefix(s string) netip.Prefix {
	text, width, ok := strings.Cut(s, "/")
	addr := parseAddr(text)
	bits, e := strconv.Atoi(width)
	require(ok && e == nil && len(width) <= 3 && strings.Trim(width, "0123456789") == "" && bits >= 0 && bits <= addr.BitLen(), "expected CIDR")
	return netip.PrefixFrom(addr, bits)
}
func addressSpan(p netip.Prefix) span {
	lo := addrNumber(p.Masked().Addr())
	return span{lo, new(big.Int).Add(lo, pow(p.Addr().BitLen()-p.Bits()))}
}
func portSpan(x any) span {
	v := array(x)
	require(len(v) == 2, "expected port pair")
	l := integer(v[0], 0, 65535)
	h := integer(v[1], l, 65535)
	return span{num(l), num(h + 1)}
}
func (b region) has(p coords) bool {
	for i, x := range p {
		if x.Cmp(b[i].lo) < 0 || x.Cmp(b[i].end) >= 0 {
			return false
		}
	}
	return true
}
func (b region) covers(cell region) bool {
	for i, x := range b {
		if x.lo.Cmp(cell[i].lo) > 0 || x.end.Cmp(cell[i].end) < 0 {
			return false
		}
	}
	return true
}
func (b region) corner() coords { return coords{b[0].lo, b[1].lo, b[2].lo, b[3].lo} }

type entry struct {
	family, index, dir int
	allow              bool
	proto              string
	ingress, egress    selector
	src, dst           netip.Prefix
	bounds             region
}

func (r entry) applies(v inventory, i, o int) bool {
	return (r.dir == 0 || r.dir == path(i, o)) && r.ingress.matches(v, i) && r.egress.matches(v, o)
}
func parseEntry(v inventory, row any, index int) entry {
	m := fields(row, "action src dst protocol", "direction iif oif sport dport")
	r := entry{index: index, proto: str(m["protocol"]), allow: pick(m["action"], "deny", "permit") == 1, src: prefix(str(m["src"])).Masked(), dst: prefix(str(m["dst"])).Masked()}
	r.family = family(r.src.Addr())
	require(r.family == family(r.dst.Addr()) && slices.Contains(protocolsFor(r.family), r.proto), "protocol or family mismatch")
	r.bounds = region{addressSpan(r.src), addressSpan(r.dst), {num(0), num(1)}, {num(0), num(1)}}
	for i, k := range []string{"sport", "dport"} {
		val, ok := m[k]
		if r.proto == "tcp" || r.proto == "udp" {
			r.bounds[i+2] = portSpan(val)
		} else {
			require(!ok, "ICMP has no port selectors")
		}
	}
	r.dir = pick(opt(m, "direction", "any"), directions...)
	r.ingress = v.selector(opt(m, "iif", "*"))
	r.egress = v.selector(opt(m, "oif", "*"))
	for i := 0; i < len(v.links)+2; i++ {
		for o := 0; o < len(v.links)+2; o++ {
			if (i != 0 || o != 0) && r.applies(v, i, o) {
				return r
			}
		}
	}
	panic(invalidDocument("impossible interface combination"))
}
func (r entry) term() string {
	s, d := r.bounds[2], r.bounds[3]
	if r.proto != "tcp" && r.proto != "udp" {
		s.end = num(65536)
		d.end = num(65536)
	}
	return format("record { guard = record { path = %d; ingress = %s; egress = %s }; predicate = record { family = %d; rule = record { src = %s; src_prefix = %d; dst = %s; dst_prefix = %d; protocol = %d; sport_lo = %s; sport_hi = %s; dport_lo = %s; dport_hi = %s; permit = %t } } }", r.dir, r.ingress.term(), r.egress.term(), r.family, r.bounds[0].lo, r.src.Bits(), r.bounds[1].lo, r.dst.Bits(), stackNumbers[r.proto], s.lo, last(s.end), d.lo, last(d.end), r.allow)
}

type flow struct {
	i, o, f  int
	proto    string
	point    coords
	expected string
}

func parseFlow(v inventory, data any) flow {
	m := fields(data, "iif oif src dst protocol sport dport expected")
	f := flow{i: v.id(str(m["iif"])), o: v.id(str(m["oif"])), proto: str(m["protocol"]), expected: str(m["expected"])}
	pick(f.expected, "accept", "drop")
	a, b := parseAddr(m["src"]), parseAddr(m["dst"])
	f.f = family(a)
	require(f.i+f.o != 0 && f.f == family(b) && slices.Contains(protocolsFor(f.f), f.proto), "invalid packet context")
	limit := 0
	if f.proto == "tcp" || f.proto == "udp" {
		limit = 65535
	}
	f.point = coords{addrNumber(a), addrNumber(b), num(integer(m["sport"], 0, limit)), num(integer(m["dport"], 0, limit))}
	return f
}
func (f flow) packet() string {
	return format("record { src = %s; dst = %s; protocol = %d; sport = %s; dport = %s }", f.point[0], f.point[1], stackNumbers[f.proto], f.point[2], f.point[3])
}
func (f flow) header() string {
	return format("record { family = %d; fragment = false; packet = %s }", f.f, f.packet())
}

type groups [5][]entry

func (g groups) cost() int {
	n := 5
	for _, row := range g {
		n += len(row)
	}
	return n
}
func (g groups) filter(test func(entry) bool) groups {
	var sub groups
	for i, list := range g {
		for _, r := range list {
			if test(r) {
				sub[i] = append(sub[i], r)
			}
		}
	}
	return sub
}
func (g groups) lookup(v inventory, f flow) (wins [5]*entry) {
	for k, list := range g {
		for j := range list {
			r := &list[j]
			if r.family == f.f && r.proto == f.proto && r.applies(v, f.i, f.o) && r.bounds.has(f.point) {
				wins[k] = r
				break
			}
		}
	}
	return
}
func profileFlags(w [5]*entry) [3]bool {
	permits := func(k int) bool { return w[k] != nil && w[k].allow }
	a, b := permits(0), permits(1)
	return [3]bool{b && !a && !permits(2), permits(3) && !b, b && permits(4)}
}
func violations(w [5]*entry) []string {
	res := []string{}
	for i, bad := range profileFlags(w) {
		if bad {
			res = append(res, reasons[i])
		}
	}
	return res
}
func winDecision(r *entry) Decision {
	if r == nil {
		return Decision{Action: "deny"}
	}
	a := "deny"
	if r.allow {
		a = "permit"
	}
	idx := r.index
	return Decision{Action: a, Index: &idx}
}
func decisionProof(d Decision) string {
	i := "none"
	if d.Index != nil {
		i = format("some %d", *d.Index)
	}
	return format("record { valid = true; permit = %t; index = %s }", d.Action == "permit", i)
}
func (g groups) policy(v inventory, key string) string {
	quote := func(l []string) string {
		var a []string
		for _, s := range l {
			a = append(a, strconv.Quote(s))
		}
		return list(a)
	}
	var l []string
	for _, i := range v.assignment {
		l = append(l, strconv.Itoa(i))
	}
	out := format("abbrev pub %s_links : List String\n%s_links = %s\nabbrev pub %s_zones : List String\n%s_zones = %s\nabbrev pub %s : Policy\n%s = record {\n  zones = %s", key, key, quote(v.links), key, key, quote(v.zones), key, key, list(l))
	for i, rows := range g {
		terms := []string{}
		for _, r := range rows {
			terms = append(terms, r.term())
		}
		out += ";\n  " + names[i] + " = " + strings.Join(append(terms, "[]"), " ∷\n    ")
	}
	return out + "\n}\n"
}
func networkPolicies(d documents, tracking bool) (inventory, []groups) {
	extra := ""
	if tracking {
		extra = "assumptions"
	}
	op := fields(document(d["operator"]), "interfaces exceptions management forbidden", extra)
	v := inventoryOf(op["interfaces"])
	raw := [5]any{document(d["current"]), document(d["candidate"]), op["exceptions"], op["management"], op["forbidden"]}
	views := []string{""}
	if tracking {
		views = trackingViews
		b, _ := json.Marshal(op["assumptions"])
		require(string(b) == trackingAssumptions, "invalid tracking assumptions")
		for _, val := range raw {
			fields(val, strings.Join(views, " "))
		}
	}
	table := make([]groups, len(views))
	remaining := 256
	for h, view := range views {
		for k, doc := range raw {
			if tracking {
				doc = doc.(object)[view]
			}
			rows := array(doc)
			remaining -= len(rows)
			require(remaining >= 0, "too many profile rules")
			for n, row := range rows {
				table[h][k] = append(table[h][k], parseEntry(v, row, n))
			}
		}
	}
	return v, table
}
