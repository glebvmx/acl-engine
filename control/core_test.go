// SPDX-License-Identifier: Apache-2.0

package control

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// These are executable differential checks. Their expectations come from
// the Engine lookup, independently of AnTT's universal contracts.
const mixedProgram = `// SPDX-License-Identifier: Apache-2.0
#![total]
use core::mem::size_of_val;
use rattle_net_acl::{Header, Predicate, Decision, mixed_classify, prepare_mixed, mixed_audit, change, valid_predicate};

fn exact(d: Decision, allow: bool, pos: usize, found: bool) -> bool {
    d.valid && d.permit == allow && match d.index { Some(i) => found && i == pos, None => !found }
}

fn row(f: u8, dst: u128, len: u8, proto: u8, lo: u16, hi: u16, allow: bool) -> Predicate {
    Predicate { family: f, src: 0, src_prefix: 0, dst: dst, dst_prefix: len, protocol: proto,
        sport_lo: 0, sport_hi: 65535, dport_lo: lo, dport_hi: hi, permit: allow }
}
`

func fixtureDecision(d Decision) string {
	pos := 0
	if d.Index != nil {
		pos = *d.Index
	}
	return fmt.Sprintf("%t, %d, %t", d.Action == "permit", pos, d.Index != nil)
}

func TestMixedCore(t *testing.T) {
	var out strings.Builder
	out.WriteString(mixedProgram)
	var calls []string
	emit := func(body string) {
		name := fmt.Sprintf("case_%d", len(calls))
		fmt.Fprintf(&out, "\nfn %s() -> bool {\n%s\n}\n", name, body)
		calls = append(calls, "    if !"+name+"() { return 1; }")
	}
	v := inventory{}
	rule := func(dst, proto string, allow bool, lo, hi int) object {
		src := "0.0.0.0/0"
		if strings.Contains(dst, ":") {
			src = "::/0"
		}
		m := object{"action": "deny", "src": src, "dst": dst, "protocol": proto}
		if allow {
			m["action"] = "permit"
		}
		if proto == "tcp" || proto == "udp" {
			m["sport"] = []int{0, 65535}
			m["dport"] = []int{lo, hi}
		}
		return m
	}
	parse := func(m object, i int) (r entry, err error) {
		defer parseError(&err)
		return parseEntry(v, document(encodeTest(t, m)), i), nil
	}
	v4 := rule("255.255.255.255/32", "tcp", true, 65535, 65535)
	deny := rule("0.0.0.0/0", "tcp", false, 0, 65535)
	v6 := rule("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "udp", true, 0, 0)
	ping := rule("::/0", "icmpv6", true, 0, 0)
	echo := rule("0.0.0.0/0", "icmp", true, 0, 0)
	mixed := []object{v6, v4, deny, ping, echo}
	for _, tt := range []struct {
		proto string
		f     int
		dst   string
		port  int
		lists [5][]object
	}{
		{"tcp", 4, "255.255.255.255", 65535, [5][]object{nil, mixed, nil, nil, mixed}},
		{"udp", 6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 0, [5][]object{nil, mixed, mixed, nil, mixed}},
		{"tcp", 4, "255.255.255.255", 65535, [5][]object{mixed, {deny}, nil, mixed, nil}},
		{"tcp", 4, "255.255.255.255", 65535, [5][]object{{v4}, mixed}},
		{"tcp", 4, "0.0.0.0", 0, [5][]object{nil, {deny}}},
		{"icmp", 4, "0.0.0.0", 0, [5][]object{mixed, mixed}},
		{"icmpv6", 6, "::", 0, [5][]object{mixed, mixed}},
	} {
		var g groups
		var b strings.Builder
		var lists []string
		for i, rows := range tt.lists {
			var terms []string
			for j, m := range rows {
				r, err := parse(m, j)
				if err != nil {
					t.Fatal(err)
				}
				g[i] = append(g[i], r)
				hi := last(r.bounds[3].end)
				if r.proto == "icmp" || r.proto == "icmpv6" {
					hi = num(65535)
				}
				terms = append(terms, fmt.Sprintf("row(%d, %s, %d, %d, %s, %s, %t)", r.family, r.bounds[1].lo, r.dst.Bits(), stackNumbers[r.proto], r.bounds[3].lo, hi, r.allow))
			}
			lists = append(lists, "&["+strings.Join(terms, ", ")+"]")
		}
		f := flow{i: 1, f: tt.f, proto: tt.proto, point: coords{num(0), addrNumber(parseAddr(tt.dst)), num(0), num(tt.port)}}
		wins := g.lookup(v, f)
		prev, next := winDecision(wins[0]), winDecision(wins[1])
		flags := violations(wins)
		change := 0
		if prev.Action != next.Action {
			change = 1
			if next.Action == "deny" {
				change = 2
			}
		} else if fixtureDecision(prev) != fixtureDecision(next) {
			change = 3
		}
		fmt.Fprintf(&b, "    let p = Header { family: %d, fragment: false, src: 0, dst: %s, protocol: %d, sport: 0, dport: %d };\n", tt.f, f.point[1], stackNumbers[f.proto], tt.port)
		fmt.Fprintf(&b, "    let a = mixed_audit(&p, %s);\n", strings.Join(lists, ", "))
		fmt.Fprintf(&b, "    a.valid && change(&a) == %d && a.unauthorized == %t && a.missing_management == %t && a.isolation_violation == %t\n        && exact(a.previous, %s) && exact(a.candidate, %s)", change, slices.Contains(flags, reasons[0]), slices.Contains(flags, reasons[1]), slices.Contains(flags, reasons[2]), fixtureDecision(prev), fixtureDecision(next))
		emit(b.String())
	}
	for _, bad := range []struct {
		dst, proto            string
		family, width, lo, hi int
	}{
		{"::/129", "udp", 6, 129, 0, 65535}, {"0.0.0.0/33", "tcp", 4, 33, 0, 65535},
		{"::/0", "icmp", 6, 0, 0, 65535}, {"0.0.0.0/0", "icmpv6", 4, 0, 0, 65535},
		{"::/0", "tcp", 6, 0, 2, 1},
	} {
		if _, err := parse(rule(bad.dst, bad.proto, true, bad.lo, bad.hi), 0); err == nil {
			t.Fatal("accepted", bad)
		}
		emit(fmt.Sprintf("    !valid_predicate(&row(%d, 0, %d, %d, %d, %d, true))", bad.family, bad.width, stackNumbers[bad.proto], bad.lo, bad.hi))
	}
	// First rule overlaps all the other IPv4 denies. Only the last rule is
	// in the IPv6 bucket. On a miss we must examine the full original list.
	for _, n := range []int{128, 256, 512, 1024} {
		var b strings.Builder
		b.WriteString("    let rules = [\n")
		var g groups
		for j := 0; j < n; j++ {
			m := deny
			if j == n-1 {
				m = v6
			}
			r, err := parse(m, j)
			if err != nil {
				t.Fatal(err)
			}
			g[0] = append(g[0], r)
			fmt.Fprintf(&b, "        row(%d, %s, %d, %d, 0, %s, %t),\n", r.family, r.bounds[1].lo, r.dst.Bits(), stackNumbers[r.proto], last(r.bounds[3].end), r.allow)
		}
		fmt.Fprintf(&b, "    ];\n    let raw: &[Predicate] = &rules;\n    let acl = prepare_mixed(raw);\n    let idx = acl.index(6, 17, %s, 128);\n    if idx.offset() != %d { return false; }\n    if size_of_val(&rules) != %d || size_of_val(&raw) != 16 || size_of_val(&acl) != 24 || size_of_val(&idx) != 64 { return false; }\n", last(pow(128)), n-1, n*48)
		for k, f := range []flow{
			{i: 1, f: 6, proto: "udp", point: coords{num(0), last(pow(128)), num(0), num(0)}},
			{i: 1, f: 4, proto: "tcp", point: coords{num(0), num(0), num(0), num(0)}},
			{i: 1, f: 6, proto: "udp", point: coords{num(0), num(0), num(0), num(0)}},
		} {
			d := winDecision(g.lookup(v, f)[0])
			fmt.Fprintf(&b, "    let p%d = Header { family: %d, fragment: false, src: 0, dst: %s, protocol: %d, sport: 0, dport: 0 };\n", k, f.f, f.point[1], stackNumbers[f.proto])
			for _, expr := range []string{"mixed_classify(&p%d, &rules)", "acl.classify(&p%d)", "idx.classify(&p%d)"} {
				fmt.Fprintf(&b, "    if !exact(%s, %s) { return false; }\n", fmt.Sprintf(expr, k), fixtureDecision(d))
			}
		}
		emit(b.String() + "    true")
	}
	fmt.Fprintf(&out, "\nfn main() -> u8 {\n%s\n    0\n}\n", strings.Join(calls, "\n"))
	if dir := os.Getenv("ACL_FIXTURE_DIR"); dir != "" {
		if !fixtureName.MatchString(dir) {
			t.Fatal(dir)
		}
		file, err := os.OpenFile("../"+dir+"/mixed.rt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.WriteString(out.String())
		if e := file.Close(); e != nil || err != nil {
			t.Fatal(err, e)
		}
	}
}
