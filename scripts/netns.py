# SPDX-License-Identifier: Apache-2.0
"""Compare a verified executable with a hand-written nftables fixture."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys


def run(*args, **kwargs):
    return subprocess.run(args, text=True, check=True, capture_output=True, **kwargs).stdout


def counters():
    table = json.loads(run("nft", "-j", "list", "chain", "ip", "acl_oracle", "incoming"))
    values = [term["counter"]["packets"]
              for row in table["nftables"]
              for term in row.get("rule", {}).get("expr", []) if "counter" in term]
    if len(values) != 3:
        raise RuntimeError(f"Expected three rule counters, got {values}")
    return values


def check():
    if len(sys.argv) != 2 or os.readlink("/proc/self/ns/net") == sys.argv[1]:
        raise RuntimeError("Run via verify.sh in a fresh network namespace")
    interfaces = [x["ifname"] for x in json.loads(run("ip", "-j", "link", "show"))]
    if interfaces != ["lo"]:
        raise RuntimeError(f"Unexpected interfaces {interfaces}")
    run("ip", "link", "set", "lo", "up")
    run("nft", "-f", "-", input="""
table ip acl_oracle {
  chain incoming {
    type filter hook input priority 0; policy drop;
    ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp sport 44000 udp dport 42001 counter accept
    udp dport 42001-42002 counter drop
    counter
  }
}
""")
    probe = Path("bazel-bin/wire/wire_probe")
    packed = subprocess.run([probe], timeout=10).returncode
    if packed != 70:
        raise RuntimeError(f"Unexpected exit status from the Rattle probe {packed}")
    cases = [(1, 42001), (1, 42002), (1, 42003), (2, 42001)]
    names = ("implicit deny", "explicit deny", "permit")
    for i, (source_octet, port) in enumerate(cases):
        verdict = (packed >> (2 * i)) & 3
        src = (f"127.0.0.{source_octet}", 44000)
        dest = ("127.0.0.1", port)
        before = counters()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            listener.bind(dest)
            listener.settimeout(0.4)
            sender.bind(src)
            sender.sendto(b"acl", dest)
            try:
                received = listener.recvfrom(32)
            except TimeoutError:
                received = None
        delta = [a - b for a, b in zip(counters(), before)]
        expected = [0, 0, 0]
        expected[2 - verdict] = 1
        if received != ((b"acl", src) if verdict == 2 else None) or delta != expected:
            raise RuntimeError(f"Case {i} disagrees with Rattle, received {received}, counters {delta}")
        print(f"{src[0]}:{src[1]} -> {dest[0]}:{port}  {names[verdict]}  {delta}")
    run("nft", "delete", "table", "ip", "acl_oracle")


if __name__ == "__main__":
    check()
