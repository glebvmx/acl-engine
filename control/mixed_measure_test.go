// SPDX-License-Identifier: Apache-2.0

package control

import (
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// Enumerate eight headers per window with netip. Check individual decisions
// in Rattle and the sums of all eight predicates in AnTT. The source port
// ranges over 0..1, destination port over 65534..65535, destination over
// the last excluded and first included address (0 and 1 for /0).
const windowGoals = `-- SPDX-License-Identifier: Apache-2.0
from Prim.Native.Nat use ℕ, ◌+◌
from std.Bool use true, false
from std.Path use refl, ◌≡◌
from std.List use [], ◌∷◌
from Rattle.rattle_net_acl.specs use slot, Predicate
from Rattle.rattle_net_acl.specs.Coverage use Box, box, span, Tree, leaf, cut, destination, destination_port
from Rattle.rattle_net_acl.specs.Mixed use Policy, policy, checked, count, summary, totals, ValidBox

abbrev acl : ℕ → ℕ → ℕ → Policy
acl f ip k =
  let row = λ (x n lo : ℕ). slot true (record { family = f; rule = record {
    src = 0; src_prefix = 0; dst = x; dst_prefix = n; protocol = 6;
    sport_lo = 0; sport_hi = 65535; dport_lo = lo; dport_hi = 65535; permit = true } }) in
  let allow = row ip k 65535 in
  let broad = row 0 0 0 in
  policy [] (slot false broad.predicate ∷ allow ∷ []) [] (broad ∷ []) (allow ∷ [])

abbrev window : ℕ → Box
window lo = box 6 (span 0 0) (span lo (lo + 1)) (span 0 1) (span 65534 65535)

abbrev partition : ℕ → Tree
partition lo = cut destination lo (cut destination_port 65534 leaf leaf)
                                   (cut destination_port 65534 leaf leaf)
`

const windowProgram = `// SPDX-License-Identifier: Apache-2.0
#![total]
use rattle_net_acl::{Header, Slot, Predicate, audit_slots};

fn row(f: u8, ip: u128, k: u8, lo: u16, on: bool) -> Slot {
    Slot { enabled: on, predicate: Predicate { family: f, src: 0, src_prefix: 0,
        dst: ip, dst_prefix: k, protocol: 6, sport_lo: 0, sport_hi: 65535,
        dport_lo: lo, dport_hi: 65535, permit: true } }
}

fn probe(f: u8, ip: u128, k: u8, dst: u128, sport: u16, dport: u16, permit: bool) -> bool {
    let p = Header { family: f, fragment: false, src: 0, dst, protocol: 6, sport, dport };
    let rules = [row(f, 0, 0, 0, false), row(f, ip, k, 65535, true)];
    let a = audit_slots(&p, &[], &rules, &[], &[row(f, 0, 0, 0, true)], &[row(f, ip, k, 65535, true)]);
    a.valid && !a.previous.permit && !a.previous.index.is_some()
        && a.candidate.permit == permit && a.unauthorized == permit
        && a.missing_management != permit && a.isolation_violation == permit
        && match a.candidate.index { Some(i) => permit && i == 1, None => !permit }
}

fn main() -> u8 {
`

func TestCoreWindows(t *testing.T) {
	var rt, goals strings.Builder
	rt.WriteString(windowProgram)
	goals.WriteString(windowGoals)
	for _, f := range []int{4, 6} {
		widths := []int{0, 32}
		bits := 32
		if f == 6 {
			widths = []int{0, 32, 63, 64, 65, 127, 128}
			bits = 128
		}
		top := last(pow(bits))
		for _, k := range widths {
			block := netip.PrefixFrom(asAddr(f, top), k)
			lo := num(0)
			if k != 0 {
				lo = last(addrNumber(block.Masked().Addr()))
			}
			n := 0
			for d := 0; d < 2; d++ {
				dst := new(big.Int).Add(lo, num(d))
				for sport := 0; sport < 2; sport++ {
					for dport := 65534; dport <= 65535; dport++ {
						permit := block.Contains(asAddr(f, dst)) && dport == 65535
						if permit {
							n++
						}
						fmt.Fprintf(&rt, "    if !probe(%d, %s, %d, %s, %d, %d, %t) { return 1; }\n", f, top, k, dst, sport, dport, permit)
					}
				}
			}
			if (k == 0 && n != 4) || (k != 0 && n != 2) {
				t.Fatal(f, k, n)
			}
			fmt.Fprintf(&goals, `
pub window_%[1]d_%[2]d : ValidBox %[1]d (window %[3]s) ×
    (checked (acl %[1]d %[4]s %[2]d) %[1]d (window %[3]s) (partition %[3]s) ≡ true) ×
    (summary (λ pred. count pred (acl %[1]d %[4]s %[2]d) %[1]d (window %[3]s) (partition %[3]s))
      ≡ totals %[5]d 0 %[5]d %[6]d %[5]d 0 8 %[5]d)
window_%[1]d_%[2]d = (λ p h. grind_qf (h.0, h.1, h.2, h.3, h.4), refl, refl)
`, f, k, lo, top, n, 8-n)
		}
	}
	rt.WriteString("    0\n}\n")
	if dir := os.Getenv("ACL_FIXTURE_DIR"); dir != "" {
		if !fixtureName.MatchString(dir) {
			t.Fatal(dir)
		}
		for name, body := range map[string]string{"windows.rt": rt.String(), "Windows.antt": goals.String()} {
			file, err := os.OpenFile("../"+dir+"/"+name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			_, err = file.WriteString(body)
			if e := file.Close(); e != nil || err != nil {
				t.Fatal(err, e)
			}
		}
	}
}
