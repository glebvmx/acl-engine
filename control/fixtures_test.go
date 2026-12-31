// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"math/big"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func fixtureRule(proto, src, dst string, port int) object {
	return object{"action": "permit", "protocol": proto, "src": src, "dst": dst, "sport": []int{0, 65535}, "dport": []int{port, port}}
}
func edgeSet(n int, overlap bool) map[string]any {
	management := fixtureRule("tcp", "198.51.100.40/32", "10.0.0.5/32", 22)
	guest := fixtureRule("tcp", "192.168.50.17/32", "10.0.0.5/32", 22)
	deny := fixtureRule("tcp", "192.168.50.17/32", "10.0.0.5/32", 22)
	deny["action"] = "deny"
	https := fixtureRule("tcp", "198.51.100.0/24", "192.0.2.10/32", 443)
	dns := fixtureRule("udp", "203.0.113.0/24", "192.0.2.53/32", 53)
	old := []object{management}
	for port := 9998 + n; port >= 10000; port-- {
		rule := fixtureRule("udp", "0.0.0.0/0", "192.0.2.80/32", port)
		if overlap {
			rule["dport"] = []int{port, 9998 + n}
		}
		old = append(old, rule)
	}
	next := append(slices.Clone(old[:46]), deny)
	next = append(next, old[46:min(n, MaxRules-3)]...)
	next = append(next, https, dns)
	op := object{"management": []object{management}, "exceptions": []object{guest, https, dns}, "forbidden": []object{guest}}
	rejected := slices.Clone(next)
	rejected[46] = guest
	return map[string]any{"current": old, "approved": next, "rejected": rejected, "operator": op}
}

var fixtureName = regexp.MustCompile(`^fixture_[A-Za-z0-9]{8}$`)

const indexProgram = `// SPDX-License-Identifier: Apache-2.0
#![total]
use rattle_net_acl::{classify, prepare, Rule, Packet, Decision, TCP, UDP};

fn permits(d: Decision, pos: usize) -> bool
    ensures { result ≡ (d.valid && d.permit && elim d.index [ Some i ↦ eqb i pos | None ↦ false ]) }
{
    d.valid && d.permit && match d.index { Some(i) => i == pos, None => false }
}

fn main() -> u8
    ensures { result ≡ 0 }
{
    let rules = [
@ROWS@
    ];
    let acl = prepare(&rules);
    let tcp = acl.index(TCP, 0, 0);
    let web = acl.index(TCP, 0xc0000200, 24);
    let udp = acl.index(UDP, 0, 0);
    let dns = acl.index(UDP, 0xc0000235, 32);
    let p = Packet { src: 0xc6336401, dst: 0xc000020a, protocol: TCP, sport: 4321, dport: 443 };
    let q = Packet { src: 0xcb007101, dst: 0xc0000235, protocol: UDP, sport: 4321, dport: 53 };
    if tcp.offset() != 0 || web.offset() != 129 { return 1; }
    if udp.offset() != 1 || dns.offset() != 130 { return 2; }
    if !permits(classify(&p, &rules), 129) || !permits(tcp.classify(&p), 129)
        || !permits(web.classify(&p), 129) { return 3; }
    if !permits(classify(&q, &rules), 130) || !permits(udp.classify(&q), 130)
        || !permits(dns.classify(&q), 130) { return 4; }
    let covered = [
@COVERED@
    ];
    let first = Packet { src: 0, dst: 0, protocol: TCP, sport: 0, dport: 32768 };
    if !permits(classify(&first, &covered), 1) { return 5; }
    0
}
`

func rattleRows(rules []rule) string {
	rows := []string{}
	for _, r := range rules {
		a, b, c, d := r.bounds[0], r.bounds[1], r.bounds[2], r.bounds[3]
		rows = append(rows, fmt.Sprintf("        Rule { src: %d, src_prefix: %d, dst: %d, dst_prefix: %d, protocol: %s, sport_lo: %d, sport_hi: %d, dport_lo: %d, dport_hi: %d, permit: %t }", a.lo, 33-bits.Len64(a.end-a.lo), b.lo, 33-bits.Len64(b.end-b.lo), strings.ToUpper(r.protocol), c.lo, c.end-1, d.lo, d.end-1, r.permit))
	}
	return strings.Join(rows, ",\n")
}

func TestFixtureSources(t *testing.T) {
	docs := edgeSet(128, false)
	s := snapshot{current: encodeTest(t, docs["current"]), candidate: encodeTest(t, docs["approved"]), operator: encodeTest(t, docs["operator"])}
	g, e := parsePolicies(s, false)
	if e != nil || len(g[1]) != 131 {
		t.Fatal(e)
	}
	program := strings.Replace(indexProgram, "@ROWS@", rattleRows(g[1]), 1)

	// Check the first added packet against the full four-axis candidate in
	// Rattle, including the suffix omitted from the diagnostic partition.
	covered, err := parsePolicies(sample("[]", string(encodeTest(t, volumeInput(4))), emptyGuard), false)
	if err != nil {
		t.Fatal(err)
	}
	diff, err := compare(context.Background(), covered, DefaultBudget)
	first := diff.Changes["added"]
	if err != nil || first.Src != "0.0.0.0" || first.Dst != "0.0.0.0" || first.Protocol != "tcp" ||
		first.Sport != 0 || first.Dport != 32768 || first.Candidate.Action != "permit" ||
		first.Candidate.Index == nil || *first.Candidate.Index != 1 {
		t.Fatal("unexpected four-axis witness", first, err)
	}
	program = strings.Replace(program, "@COVERED@", rattleRows(covered[1]), 1)
	var goals strings.Builder
	addr := netip.MustParseAddr("2001:db8:abc:deff:ffff:ffff:ffff:fffe")
	for width := 0; width <= 128; width++ {
		p := netip.PrefixFrom(addr, width).Masked()
		b := addressSpan(p)
		for n, x := range []*big.Int{b.lo, last(b.end), last(b.lo), b.end} {
			if x.Sign() < 0 || x.BitLen() > 128 {
				continue
			}
			key := fmt.Sprintf("prefix_case_%d_%d", width, n)
			fmt.Fprintf(&goals, "pub %s : core.prefix 6 %s %s %d ≡ %t\n%s = refl\n", key, x, addrNumber(addr), width, p.Contains(asAddr(6, x)), key)
		}
	}
	dir := os.Getenv("ACL_FIXTURE_DIR")
	if dir != "" {
		if !fixtureName.MatchString(dir) {
			t.Fatal("unexpected fixture destination")
		}
		for file, body := range map[string]string{"index.rt": program, "network.antt": goals.String()} {
			f, err := os.OpenFile("../"+dir+"/"+file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.WriteString(body)
			if closeErr := f.Close(); err != nil || closeErr != nil {
				t.Fatal(err, closeErr)
			}
		}
	}
}

func TestExportEdge(t *testing.T) {
	size := 128
	if requested := os.Getenv("ACL_EDGE_SIZE"); requested != "" {
		n, e := strconv.Atoi(requested)
		if e != nil || n < 46 || n > MaxRules {
			t.Fatal("expected 46..1024 current rules")
		}
		size = n
	}
	overlap := os.Getenv("ACL_EDGE_OVERLAP")
	if overlap != "" && overlap != "1" {
		t.Fatal("expected 1 or unset")
	}
	dir := os.Getenv("ACL_EDGE_DIR")
	if dir == "" {
		dir = filepath.Join(t.TempDir(), "edge")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range edgeSet(size, overlap == "1") {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), append(encodeTest(t, data), '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
