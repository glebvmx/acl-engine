# SPDX-License-Identifier: Apache-2.0
"""Exercise generated IPv4 rulesets in a fresh loopback-only network namespace."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from nft_policy import check as check_table, encode
from scale import edge_in


def run(*args, **kwargs):
    return subprocess.run(args, text=True, check=True, capture_output=True, **kwargs).stdout


def counters(rows):
    data = run("nft", "-nj", "list", "table", "ip", "rattle_acl").encode()
    return check_table(rows, data, listing=True)


def install(rows):
    data = encode(rows)
    check_table(rows, data)
    run("nft", "-j", "-f", "-", input=data.decode())
    if any(counters(rows)):
        raise RuntimeError("new table has unexpected traffic")


def service_cases():
    # Deny the guest before the broader management rule for each protocol.
    host, subnet = "127.0.0.1/32", "127.0.0.0/8"
    guest = "127.0.0.3/32"
    ports = [0, 65535]
    tcp = dict(action="permit", protocol="tcp", src=subnet, dst=host, sport=ports, dport=[42004, 42004])
    icmp = dict(action="permit", protocol="icmp", src=subnet, dst=host)
    rows = [dict(tcp, src=guest, action="deny"), tcp,
            dict(tcp, src=host, dst=subnet, sport=[42004, 42004], dport=ports),
            dict(icmp, src=guest, action="deny"), icmp, dict(icmp, src=host, dst=subnet)]
    install(rows)
    dest = ("127.0.0.1", 42004)
    with socket.socket() as listener:
        listener.bind(dest)
        listener.listen()
        listener.settimeout(1)
        for source, allowed in (("127.0.0.2", True), ("127.0.0.3", False)):
            before = counters(rows)
            with socket.socket() as client:
                client.bind((source, 0))
                client.settimeout(0.5)
                try:
                    client.connect(dest)
                except TimeoutError:
                    connected = False
                else:
                    stream, peer = listener.accept()
                    with stream:
                        connected = peer[0] == source
            after = counters(rows)
            winner = 1 if allowed else 0
            if connected != allowed or after[winner+1] <= before[winner+1]:
                raise RuntimeError(f"TCP mismatch for {source}")
            print(f"TCP {source} -> {dest[0]}:{dest[1]}  connected={connected}")
            before = after
            ping = subprocess.run(["ping", "-n", "-c", "1", "-W", "1", "-I", source, dest[0]],
                                  capture_output=True, timeout=3)
            after = counters(rows)
            winner = 4 if allowed else 3
            if ping.returncode != (0 if allowed else 1) or after[winner+1] != before[winner+1] + 1:
                raise RuntimeError(f"ICMP mismatch for {source}")
            print(f"ICMP {source} -> {dest[0]}  reply={allowed}")


def check():
    if len(sys.argv) != 2 or os.readlink("/proc/self/ns/net") == sys.argv[1]:
        raise RuntimeError("Run via verify.sh in a fresh network namespace")
    interfaces = [x["ifname"] for x in json.loads(run("ip", "-j", "link", "show"))]
    if interfaces != ["lo"]:
        raise RuntimeError(f"Unexpected interfaces {interfaces}")
    run("ip", "link", "set", "lo", "up")
    install([])
    install(edge_in()["approved"])
    rows = [
        dict(action="permit", protocol="udp", src="127.0.0.1/32", dst="127.0.0.1/32",
             sport=[44000, 44000], dport=[42001, 42001]),
        dict(action="deny", protocol="udp", src="0.0.0.0/0", dst="0.0.0.0/0",
             sport=[0, 65535], dport=[42001, 42002]),
    ]
    install(rows)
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
        before = counters(rows)[1:]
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
        delta = [a - b for a, b in zip(counters(rows)[1:], before)]
        expected = [0, 0, 0]
        expected[2 - verdict] = 1
        if received != ((b"acl", src) if verdict == 2 else None) or delta != expected:
            raise RuntimeError(f"Case {i} disagrees with Rattle, received {received}, counters {delta}")
        print(f"{src[0]}:{src[1]} -> {dest[0]}:{port}  {names[verdict]}  {delta}")
    service_cases()
    run("nft", "delete", "table", "ip", "rattle_acl")


if __name__ == "__main__":
    check()
