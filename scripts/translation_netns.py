# SPDX-License-Identifier: Apache-2.0
"""Check both fixed DNAT allocations plus SNAT, redirect and masquerade in isolation."""
from ipaddress import IPv4Address
from pathlib import Path
import sys

from execution_netns import LAN, WAN, counters, listener, received, router, run
from profile import lookup
from translation import parse, reverse

TABLE = """
table ip bindings {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42000 udp dport 42001 counter dnat to 198.51.100.2:PORT comment "dnat"
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42001 udp dport 42001 counter redirect to :42000 comment "redirect"
 }
 chain post {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "wan0" ip daddr 198.51.100.2 udp sport 42001 udp dport 42000 counter snat to 198.51.100.1:42000 comment "snat"
  oifname "wan0" ip daddr 198.51.100.2 udp sport 42000 udp dport 42001 ct status != dnat counter masquerade to :42000 comment "masquerade"
 }
 chain isolate {
  type filter hook forward priority filter; policy accept;
  ct status dnat ip saddr 192.0.2.2 ip daddr 198.51.100.2 udp dport 42001 counter drop comment "blocked"
 }
}
"""


def address(point):
    return [str(IPv4Address(point[0])), point[2]]


def check(parent, port):
    if port not in (42000, 42001):
        raise ValueError("unexpected fixture port")
    inv, groups, choices = parse({k: Path("examples", name+".json").read_bytes() for k, name in
                                 (("current", "current"), ("candidate", "nat-approved"),
                                  ("operator", "nat-operator"), ("bindings", "nat-bindings"))})
    with router(parent) as (lan, wan), listener(LAN+".1", 42000) as local:
        run("nft", "-f", "-", input=TABLE.replace("PORT", str(port)))
        for c in choices:
            if c.kind == "dnat" and c.target[1] != port:
                continue
            if c.kind != "dnat" and port != 42000:
                continue
            mapped = c.translated()
            rule = lookup(inv, groups[1], c.i, c.o, 4, c.proto, mapped)
            allowed = bool(rule and rule.permit)
            expected = counters()
            expected[c.kind] += 1
            if not allowed:
                expected["blocked"] += 1
            # A confirmed session must reuse its first binding on packet two.
            for _ in range(2 if allowed else 1):
                lan("reply", c.original[2], *address(reverse(c.original)))
                src = received(local) if not c.o else wan("read", mapped[3])
                if src != (address(mapped) if allowed else None) or counters() != expected:
                    raise RuntimeError(f"forward NAT mismatch {c} {src} {expected} {counters()}")
                if not allowed:
                    break
                if c.o:
                    wan("reply", mapped[3], *src)
                else:
                    local.sendto(b"hooks", tuple(src))
                peer = lan("read", c.original[2])
                if peer != address(c.restored()) or counters() != expected:
                    raise RuntimeError(f"reverse NAT mismatch {c} {peer} {counters()}")
            print(f"{c.kind} {c.original[2:]} -> {mapped[2:]} permit={allowed} {expected}")


if __name__ == "__main__":
    check(sys.argv[1], int(sys.argv[2]))
