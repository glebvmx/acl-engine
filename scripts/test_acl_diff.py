# SPDX-License-Identifier: Apache-2.0
from ipaddress import IPv4Address, IPv4Network
import itertools
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from acl_diff import compare, load

EMPTY = {"exceptions": [], "management": [], "forbidden": []}
ALL = {"action": "permit", "protocol": "tcp", "src": "0.0.0.0/0", "dst": "0.0.0.0/0",
       "sport": [0, 65535], "dport": [0, 65535]}
TOP = dict(ALL, src="255.255.255.255/32", dst="255.255.255.255/32",
           sport=[65535, 65535], dport=[65535, 65535])
PING = {"action": "permit", "protocol": "icmp", "src": "0.0.0.0/0", "dst": "0.0.0.0/0"}


def direct(packet, rules):
    proto, src, dst, sport, dport = packet
    for index, row in enumerate(rules):
        if proto != row["protocol"]:
            continue
        if src not in IPv4Network(row["src"], strict=False) or dst not in IPv4Network(row["dst"], strict=False):
            continue
        if proto != "icmp":
            if not row["sport"][0] <= sport <= row["sport"][1]:
                continue
            if not row["dport"][0] <= dport <= row["dport"][1]:
                continue
        return row["action"] == "permit", index
    return False, None


class Analysis(unittest.TestCase):
    def test_high_endpoint_and_volume(self):
        result = compare([], [TOP], EMPTY)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["added"], "1")
        self.assertEqual(result["violations"]["unauthorized"]["dport"], 65535)
        result = compare([ALL, PING, dict(ALL, protocol="udp")], [], EMPTY)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(int(result["removed"]), 2**97 + 2**64)
        self.assertFalse(result["equivalent"])

    def test_first_match_and_shadow(self):
        block = dict(TOP, action="deny")
        answer = compare([ALL], [block, ALL, TOP], EMPTY)
        self.assertEqual(answer["removed"], "1")
        self.assertEqual(answer["changes"]["removed"]["candidate"], {"action": "deny", "index": 0})
        self.assertEqual(answer["candidate_shadowing"],
                         [{"index": 1, "shadow": "partial"}, {"index": 2, "shadow": "full"}])
        others = [dict(ALL, sport=[0, 32767]), dict(ALL, sport=[32768, 65535]), block]
        result = compare([ALL], others, EMPTY)
        self.assertTrue(result["equivalent"])
        self.assertEqual(result["candidate_shadowing"], [{"index": 2, "shadow": "full"}])

    def test_independent_invariants(self):
        guard = dict(EMPTY, exceptions=[ALL], management=[PING], forbidden=[TOP])
        report = compare([], [ALL], guard)
        self.assertEqual(set(report["violations"]), {"missing_management", "isolation_violation"})
        self.assertIsNone(report["violations"]["missing_management"]["candidate"]["index"])
        result = compare([TOP], [TOP], dict(EMPTY, forbidden=[TOP]))
        self.assertTrue(result["equivalent"])
        self.assertEqual(result["status"], "FAIL")
        guard = dict(EMPTY, exceptions=[dict(TOP, action="deny"), ALL])
        self.assertEqual(compare([], [TOP], guard)["status"], "FAIL")
        self.assertEqual(compare([], [TOP], dict(EMPTY, exceptions=[TOP]))["status"], "PASS")

    def test_untrusted_input(self):
        for invalid in (dict(ALL, src="::/0"), dict(ALL, src="0.0.0.0/33"), dict(ALL, dst="test"),
                        dict(ALL, action="log"), dict(ALL, protocol="gre"), dict(ALL, dport=[3, 2]),
                        dict(ALL, sport=[False, 80]), dict(ALL, dport=[1, 65536]), dict(ALL, nat=True),
                        dict(ALL, fragment=False), dict(PING, sport=[0, 65535]), []):
            with self.subTest(rule=invalid), self.assertRaises(ValueError):
                compare([], [ALL, invalid], EMPTY)
        for invalid in ({}, dict(EMPTY, nat=[]), dict(EMPTY, management=[{}])):
            with self.assertRaises(ValueError):
                compare([], [], invalid)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.json"
            for raw in ('[{"action":"deny","action":"permit"}]', ' ' * 2**20 + '[]'):
                path.write_text(raw)
                with self.assertRaises(ValueError):
                    load(path)

    def test_cli(self):
        def run(candidate, *extra):
            result = subprocess.run([sys.executable, "-IB", "scripts/acl_diff.py", "examples/current.json",
                                     candidate, "--operator", "examples/operator.json", *extra],
                                    check=False, capture_output=True, text=True)
            return result.returncode, json.loads(result.stdout)
        code, result = run("examples/current.json")
        self.assertEqual((code, result["status"], result["equivalent"]), (0, "PASS", True))
        code, result = run("examples/candidate.json")
        self.assertEqual((code, result["status"], result["added"]), (1, "FAIL", str(2**32)))
        self.assertNotEqual(result["violations"]["unauthorized"]["dst"], "192.0.2.10")
        for args in (("examples/candidate.json", "--budget", "40"), ("examples/operator.json",)):
            code, result = run(*args)
            self.assertEqual((code, result["status"]), (2, "UNKNOWN"))
            self.assertNotIn("equivalent", result)

    def test_wire_against_rattle(self):
        permit = dict(ALL, protocol="udp", src="127.0.0.1/32", dst="127.0.0.1/32",
                      sport=[44000, 44000], dport=[42001, 42001])
        deny = dict(ALL, protocol="udp", action="deny", dport=[42001, 42002])
        packed = subprocess.run(["bazel-bin/wire/wire_probe"], timeout=10).returncode
        self.assertEqual(packed, 70)
        for i, (src, port) in enumerate([(1, 42001), (1, 42002), (1, 42003), (2, 42001)]):
            # Require and forbid the same singleton to recover the winner in either case.
            one = dict(permit, src=f"127.0.0.{src}/32", dport=[port, port])
            guard = dict(EMPTY, management=[one], forbidden=[one])
            result = compare([], [permit, deny], guard)["violations"]
            self.assertEqual(len(set(result) & {"missing_management", "isolation_violation"}), 1)
            sample = result.get("missing_management") or result["isolation_violation"]
            self.assertEqual((sample["src"], sample["dport"]), (f"127.0.0.{src}", port))
            decision = sample["candidate"]
            value = 2 if decision["action"] == "permit" else int(decision["index"] is not None)
            self.assertEqual(value, (packed >> (2 * i)) & 3)

    def test_exhaustive_small_policies(self):
        # All generated permits are contained in this finite domain.
        rng = random.Random(20261227)
        ips = [IPv4Address(n) for n in range(4)]
        packets = list(itertools.product(("tcp", "udp"), ips, ips, range(4), range(4)))
        packets.extend(itertools.product(("icmp",), ips, ips, (0,), (0,)))

        def random_rule():
            def network():
                return f"{rng.choice(ips)}/{rng.randrange(30, 33)}"
            row = dict(PING, src=network(), dst=network(), action=rng.choice(("permit", "deny")),
                       protocol=rng.choice(("tcp", "udp", "icmp")))
            if row["protocol"] != "icmp":
                for name in ("sport", "dport"):
                    row[name] = sorted(rng.choices(range(4), k=2))
            return row

        for _ in range(24):
            rules = [[random_rule() for _ in range(rng.randrange(7))] for _ in range(5)]
            guard = dict(zip(EMPTY, rules[2:]))
            report = compare(*rules[:2], guard)
            allowed = [{p for p in packets if direct(p, acl)[0]} for acl in rules]
            a, b, e, m, f = allowed
            expected = {"unauthorized": b-a-e, "isolation_violation": b & f, "missing_management": m-b}
            self.assertEqual(int(report["added"]), len(b-a))
            self.assertEqual(int(report["removed"]), len(a-b))
            self.assertEqual(report["equivalent"], a == b)
            self.assertEqual(set(report["violations"]), {k for k, v in expected.items() if v})
            for name, w in report["violations"].items():
                packet = (w["protocol"], IPv4Address(w["src"]), IPv4Address(w["dst"]), w["sport"], w["dport"])
                self.assertIn(packet, expected[name])
                for field, acl in zip(("previous", "candidate"), rules):
                    allow, index = direct(packet, acl)
                    self.assertEqual(w[field], {"action": "permit" if allow else "deny", "index": index})


if __name__ == "__main__":
    unittest.main()
