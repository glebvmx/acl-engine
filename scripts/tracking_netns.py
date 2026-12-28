# SPDX-License-Identifier: Apache-2.0
"""Exercise one real UDP conntrack entry across two atomic filter replacements."""
from ipaddress import IPv4Address
from pathlib import Path
import sys

from execution_netns import LAN, WAN, counters, router, run
from profile import lookup
from tracking import parse

ORIGINAL = ('iifname "lan0" oifname "wan0" ip saddr 192.0.2.2 ip daddr 198.51.100.2 '
            'udp sport 42000-42001 udp dport 42000-42001')
REPLY = ('iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr 192.0.2.2 '
         'udp sport 42000-42001 udp dport 42000-42001')


def change(case):
    # Deleting and recreating the filter table in one batch preserves the
    # namespace and its confirmed conntrack entries.
    batch = "" if case == "current" else "delete table ip tracked\n"
    batch += """table ip tracked {
 chain gate {
   type filter hook forward priority filter; policy drop;
"""
    if case == "current":
        batch += f'   ct state new ct direction original {ORIGINAL} counter accept comment "new.allow"\n'
    batch += f'   ct state established ct direction original {ORIGINAL} counter accept comment "established_original.allow"\n'
    if case != "rejected":
        batch += f'   ct state established ct direction reply {REPLY} counter accept comment "established_reply.allow"\n'
    batch += """   ct state new counter drop comment "new.deny"
   ct state established ct direction reply counter drop comment "established_reply.deny"
   ct state established ct direction original counter drop comment "established_original.deny"
 }
}
"""
    run("nft", "-f", "-", input=batch)


def check(parent):
    with router(parent) as (lan, wan):
        def probe(view, reverse=False, port=42000):
            src, dst, tx, rx, i, o = ((WAN, LAN, wan, lan, 3, 2) if reverse else (LAN, WAN, lan, wan, 2, 3))
            src, dst = src+".2", dst+".2"
            point = (int(IPv4Address(src)), int(IPv4Address(dst)), port, port)
            r = lookup(inv, views[view][1], i, o, 4, "udp", point)
            allow = bool(r and r.permit)
            expected = counters()
            expected[view+(".allow" if allow else ".deny")] += 1
            tx("reply", port, dst, port)
            observed = rx("read", port)
            if observed != ([src, port] if allow else None) or counters() != expected:
                raise RuntimeError(f"conntrack mismatch {case} {view} {expected} {observed} {counters()}")
            print(f"{case} {view} {src} -> {dst} UDP {port} permit={allow}")

        for case in ("current", "approved", "rejected"):
            inv, views = parse({k: Path(f"examples/tracking-{v}.json").read_bytes()
                                for k, v in (("operator", "operator"), ("current", "current"), ("candidate", case))})
            change(case)
            if case == "current":
                probe("new", reverse=True, port=42001)
                probe("new")
                probe("established_reply", reverse=True)
            else:
                probe("new", port=42001)
            probe("established_original")
            probe("established_reply", reverse=True)


if __name__ == "__main__":
    check(sys.argv[1])
