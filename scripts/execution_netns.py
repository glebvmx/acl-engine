# SPDX-License-Identifier: Apache-2.0
"""Isolated router and endpoints for the hook execution fixture."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from execution import Program, packet
from netns import check_fresh, run

LAN = "192.0.2"
WAN = "198.51.100"


def send(src, sport, dst, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind((src, sport))
        client.sendto(b"hooks", (dst, port))


def listener(dst, port):
    stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stream.bind((dst, port))
    stream.settimeout(0.3)
    return stream


def received(server):
    try:
        data, addr = server.recvfrom(64)
    except TimeoutError:
        return None
    if data != b"hooks":
        raise RuntimeError("unexpected payload")
    return list(addr)


def worker(parent, subnet):
    check_fresh(parent)
    print(os.readlink("/proc/self/ns/net"), flush=True)
    if input() != "start":
        raise RuntimeError("expected start")
    run("ip", "addr", "add", subnet+".2/24", "dev", "edge")
    run("ip", "link", "set", "edge", "up")
    run("ip", "route", "add", "default", "via", subnet+".1")
    print("ready", flush=True)
    with listener(subnet+".2", 42000) as one, listener(subnet+".2", 42001) as two:
        for line in sys.stdin:
            op, *args = json.loads(line)
            if op == "send":
                send(subnet+".2", *args)
                result = True
            elif op == "reply":
                sport, dst, port = args
                {42000: one, 42001: two}[sport].sendto(b"hooks", (dst, port))
                result = True
            elif op == "read":
                result = received({42000: one, 42001: two}[args[0]])
            else:
                raise RuntimeError("unknown endpoint command")
            print(json.dumps(result), flush=True)


@contextmanager
def endpoint(link, subnet):
    parent = os.readlink("/proc/self/ns/net")
    cmd = ["unshare", "--net", "--", sys.executable, "-BEs", __file__, "worker", parent, subnet]
    with subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            ns = child.stdout.readline().strip()
            if not ns or ns == parent or ns != os.readlink(f"/proc/{child.pid}/ns/net"):
                raise RuntimeError("endpoint isolation failed")
            run("ip", "link", "add", link, "type", "veth", "peer", "name", "edge")
            run("ip", "link", "set", "edge", "netns", str(child.pid))
            run("ip", "addr", "add", subnet+".1/24", "dev", link)
            run("ip", "link", "set", link, "up")
            print("start", file=child.stdin, flush=True)
            if child.stdout.readline().strip() != "ready":
                raise RuntimeError("endpoint startup failed")

            def request(*args):
                print(json.dumps(args), file=child.stdin, flush=True)
                return json.loads(child.stdout.readline())

            yield request
        finally:
            child.stdin.close()
            if child.wait(timeout=3):
                raise RuntimeError("endpoint failed")


# Independent native ruleset. Count matched rules and the policy fallback.
# Only count UDP probes so IPv6 link maintenance cannot perturb the result.
TABLE = """
table inet hooks {
 chain early {
   type filter hook forward priority -10; policy drop;
   meta l4proto udp counter accept comment "early.0"
 }
 chain before {
   type filter hook prerouting priority 0; policy accept;
   meta l4proto udp counter comment "before.policy"
 }
 chain after {
   type filter hook postrouting priority 0; policy accept;
   meta l4proto udp counter comment "after.policy"
 }
 chain local {
   type filter hook input priority 0; policy drop;
   iifname "lan0" ip saddr 192.0.2.0/24 ip daddr 192.0.2.1 udp dport 42000 counter accept comment "local.0"
   meta l4proto udp counter comment "local.policy"
 }
 chain send {
   type filter hook output priority 0; policy accept;
   meta l4proto udp counter return comment "send.0"
 }
}
table ip hooks {
 chain finish {
   counter return comment "finish.0"
 }
 chain inspect {
   counter goto finish comment "inspect.0"
   counter accept comment "inspect.1"
 }
 chain late {
   type filter hook forward priority 10; policy accept;
   meta l4proto udp counter jump inspect comment "late.0"
   iifname "lan0" oifname "wan0" ip saddr 192.0.2.0/24 ip daddr 198.51.100.0/24 udp dport 42001 counter drop comment "late.1"
   meta l4proto udp counter comment "late.policy"
 }
}
table ip6 hooks {
 chain only6 {
   type filter hook forward priority 10; policy drop;
 }
}
"""


def counters():
    return {r["comment"]: x["counter"]["packets"]
            for obj in json.loads(run("nft", "-nj", "list", "ruleset"))["nftables"]
            if (r := obj.get("rule")) and "comment" in r
            for x in r["expr"] if "counter" in x}


@contextmanager
def router(parent):
    check_fresh(parent)
    with endpoint("lan0", LAN) as lan, endpoint("wan0", WAN) as wan:
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n")
        yield lan, wan


def check(parent):
    p = Program(json.loads(Path("examples/hooks.json").read_text()))
    with router(parent) as (lan, wan):
        run("nft", "-f", "-", input=TABLE)
        for path, port in (("input", 42000), ("input", 42001), ("output", 42000),
                           ("forward", 42000), ("forward", 42001)):
            src = WAN+".1" if path == "output" else LAN+".2"
            dst = LAN+".1" if path == "input" else WAN+".2"
            flow = packet(p.inv, dict(src=src, dst=dst, protocol="udp", sport=43000,
                                      dport=port, expected="accept",
                                      iif="absent" if path == "output" else "name:lan0",
                                      oif="absent" if path == "input" else "name:wan0"))
            verdict, trace = p.evaluate(flow)
            before = counters()
            if path == "input":
                with listener(dst, port) as server:
                    lan("send", 43000, dst, port)
                    observed = received(server)
            else:
                if path == "output":
                    send(src, 43000, dst, port)
                else:
                    lan("send", 43000, dst, port)
                observed = wan("read", port)
            expected = before.copy()
            for _, chain, index in trace:
                # The return in send immediately invokes its policy.
                if chain == "send" and index is None:
                    continue
                expected[chain+"."+("policy" if index is None else str(index))] += 1
            after = counters()
            if after != expected or observed != ([src, 43000] if verdict == "accept" else None):
                raise RuntimeError(f"{path} {port} {observed} {verdict} {trace} {expected} {after}")
            print(f"{path} UDP {port} {verdict} {trace}")


if __name__ == "__main__":
    if sys.argv[1] == "worker":
        worker(*sys.argv[2:])
    else:
        check(sys.argv[1])
