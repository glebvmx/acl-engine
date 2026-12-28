# SPDX-License-Identifier: Apache-2.0
"""Compare both dual-stack examples to independent nft fixtures on identical UDP tuples."""
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import sys

from netns import check_fresh, run
from profile import lookup, parse


def counters():
    listing = json.loads(run("nft", "-nj", "list", "chain", "inet", "profile", "gate"))
    return [expr["counter"]["packets"] for obj in listing["nftables"] if "rule" in obj
            for expr in obj["rule"]["expr"] if "counter" in expr]


def probe(af, addr):
    with socket.socket(af, socket.SOCK_DGRAM) as server, socket.socket(af, socket.SOCK_DGRAM) as client:
        server.bind((addr, 42000))
        client.bind((addr, 43000))
        server.settimeout(0.25)
        client.sendto(b"profile", (addr, 42000))
        try:
            payload, source = server.recvfrom(32)
        except TimeoutError:
            return False
        if payload != b"profile" or source[:2] != (addr, 43000):
            raise RuntimeError("unexpected datagram")
        return True


def check(parent):
    check_fresh(parent)
    link = "lo"
    for case, disposition in (("approved", "drop"), ("rejected", "accept")):
        inv, groups = parse({k: Path("examples", f+".json").read_bytes() for k, f in
                             (("current", "current"), ("candidate", "profile-"+case),
                              ("operator", "profile-operator"))})
        run("nft", "-f", "-", input=f"""
table inet profile {{
  chain gate {{
    type filter hook input priority 0; policy drop;
    iifname "lan0" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp sport 43000 udp dport 42000 counter accept
    iifname "wan0" ip6 saddr ::1 ip6 daddr ::1 udp sport 43000 udp dport 42000 counter {disposition}
    iifname "lan0" ip6 saddr ::1 ip6 daddr ::1 udp sport 43000 udp dport 42000 counter accept
    meta l4proto udp udp dport 42000 counter drop
  }}
}}
""")
        for name in ("lan0", "wan0", "spare0"):
            run("ip", "link", "set", link, "down")
            run("ip", "link", "set", link, "name", name)
            run("ip", "link", "set", name, "up")
            link = name
            i = inv.names.index(name)+2 if name in inv.names else 1
            for af, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                ip = ip_address(addr)
                rule = lookup(inv, groups[1], i, 0, ip.version, "udp", (int(ip), int(ip), 43000, 42000))
                before = counters()
                allowed = probe(af, addr)
                delta = [a-b for a, b in zip(counters(), before, strict=True)]
                expected = [0]*4
                expected[rule.index if rule else 3] = 1
                if delta != expected or allowed != bool(rule and rule.permit):
                    raise RuntimeError(f"dual-stack mismatch {case} {name} {addr} {allowed} {delta}")
                print(f"{case} {name} {addr} permit={allowed} counters={delta}")
        run("nft", "delete", "table", "inet", "profile")


if __name__ == "__main__":
    check(sys.argv[1])
