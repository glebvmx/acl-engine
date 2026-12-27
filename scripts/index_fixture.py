# SPDX-License-Identifier: Apache-2.0
"""Emit a disposable Rattle consumer for the 131-rule EDGE-IN fixture."""
from acl_diff import parse_acl
from scale import edge_in


def declaration(rule):
    (src, se), (dst, de), (sp, spe), (dp, dpe) = rule.bounds
    src_prefix = 33 - (se - src).bit_length()
    dst_prefix = 33 - (de - dst).bit_length()
    return (f"        Rule {{ src: {src}, src_prefix: {src_prefix}, dst: {dst}, dst_prefix: {dst_prefix}, "
            f"protocol: {rule.protocol.upper()}, sport_lo: {sp}, sport_hi: {spe - 1}, "
            f"dport_lo: {dp}, dport_hi: {dpe - 1}, permit: {str(rule.permit).lower()} }}")


SOURCE = """// SPDX-License-Identifier: Apache-2.0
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
    0
}
"""


if __name__ == "__main__":
    rules = parse_acl(edge_in()["approved"], "approved")
    if len(rules) != 131:
        raise ValueError("expected the 131-rule EDGE-IN fixture")
    print(SOURCE.replace("@ROWS@", ",\n".join(map(declaration, rules))), end="")
