# SPDX-License-Identifier: Apache-2.0
"""Proof checks run under verify.sh's workspace lock."""
from pathlib import Path
import re
import unittest

from certificate import certificate, example
from prove import check_term
from acl_diff import Exhausted

EMPTY = {"exceptions": [], "management": [], "forbidden": []}
DNS = {"protocol": "udp", "src": "0.0.0.0/0", "dst": "255.255.255.255/32",
       "sport": [65535, 65535], "dport": [53, 53], "action": "permit"}
PING = {"protocol": "icmp", "src": "192.0.2.5/24", "dst": "0.0.0.0/0", "action": "permit"}
SSH = {"protocol": "tcp", "src": "0.0.0.0/0", "dst": "192.0.2.2/32",
       "sport": [0, 65535], "dport": [22, 22], "action": "permit"}


class Certificates(unittest.TestCase):
    def accepted(self, term):
        digest, log = check_term(term)
        self.assertIsNotNone(digest, log.decode(errors="replace")[-1800:])

    def rejected(self, term, expected):
        digest, log = check_term(term)
        self.assertIsNone(digest)
        self.assertIn(b"Certificate.antt:", log)
        self.assertIn(expected.encode(), log)
        self.assertIn(b"found 1 error", log)

    def test_checked_sources_match_json(self):
        for filename, module in (("approved.json", "Certificate"), ("candidate.json", "Counterexample")):
            self.assertEqual(example(filename), Path(f"checks/proofs/{module}.antt").read_text())

    def test_missing_split(self):
        term = re.sub(r"(?m)^tcp = .*", "tcp = leaf", example("approved.json"))
        self.rejected(term, "false ≡ true")

    def test_false_claim_despite_complete_partition(self):
        any_tcp = dict(SSH, dst="0.0.0.0/0", dport=[0, 65535])
        _, approved = certificate([], [any_tcp], dict(EMPTY, exceptions=[any_tcp]))
        forged = re.sub(r"(?s)  exceptions = .*?;\n  management", "  exceptions = [];\n  management", approved)
        self.assertIn("tcp = leaf", forged)
        self.rejected(forged, "false ≡ true")

    def test_forged_index(self):
        term = example("candidate.json").replace("index = some 0", "index = some 1")
        self.rejected(term, "unauthorized_candidate")

    def test_three_protocols(self):
        block = dict(SSH, src="10.0.0.0/8", action="deny")
        policy = [block, SSH, DNS, PING]
        guard = dict(EMPTY, management=[DNS, PING], forbidden=[dict(block, action="permit")])
        report, term = certificate([SSH, DNS, PING], policy, guard)
        self.assertEqual(report["status"], "PASS")
        self.accepted(term)

    def test_all_violation_types(self):
        report, term = certificate([PING], [dict(PING, action="deny"), DNS],
                                   dict(EMPTY, management=[PING], forbidden=[DNS]))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(set(report["violations"]),
                         {"unauthorized", "missing_management", "isolation_violation"})
        self.accepted(term)

    def test_limits(self):
        with self.assertRaises(Exhausted):
            certificate([], [SSH], EMPTY, budget=1)
        with self.assertRaises(Exhausted):
            certificate([], [SSH] * 65, EMPTY)
        with self.assertRaises(Exhausted):
            certificate([], [dict(SSH, action="deny", src=f"0.0.0.{i*2}/32") for i in range(60)], EMPTY)
        with self.assertRaises(ValueError):
            certificate([], [dict(DNS, protocol="gre")], EMPTY)


if __name__ == "__main__":
    unittest.main()
