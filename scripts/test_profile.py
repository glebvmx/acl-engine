# SPDX-License-Identifier: Apache-2.0
import contextlib
from copy import deepcopy
import io
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import profile as model
import prove


def snapshots(case):
    return {k: Path("examples", v+".json").read_bytes() for k, v in
            (("current", "current"), ("candidate", "profile-"+case), ("operator", "profile-operator"))}


def inputs(rows, **operator):
    op = dict(interfaces={"lan0": "LAN", "wan0": "WAN"}, exceptions=[], management=[], forbidden=[])
    op.update(operator)
    return {"current": b"[]", "candidate": json.dumps(rows).encode(), "operator": json.dumps(op).encode()}


V6 = dict(action="permit", protocol="tcp", src="::/0", dst="ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
          sport=[0, 0], dport=[65535, 65535])


class Verification(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(dir=".work"))
        self.enterContext(patch.object(prove, "WORK", Path(directory)))

    def test_certified_positive_and_mutations(self):
        raw = snapshots("approved")
        report = model.verify(raw)
        self.assertEqual(report["status"], "PASS")
        cert = Path(report["certificate"]).read_text()
        bind = Path(report["binding"]).read_text()
        # Omitting a row, suppressing a necessary split and renaming a zone
        # while keeping its number must each invalidate the proof.
        for bad in (cert.replace(" row_3)).1", " row_0)).1"),
                    re.sub(r"udp = \(cut .*? \}\)", "udp = leaf })", cert),
                    cert.replace('"LAN"', '"INSIDE"')):
            self.assertNotEqual(cert, bad)
            self.assertIsNone(prove.check_term(bad, bind, profile=True)[0])

    def test_recheck_exact_diagnostics(self):
        raw = snapshots("rejected")
        report = model.verify(raw)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(set(report["violations"]), {"isolation_violation"})
        w = report["violations"]["isolation_violation"]
        self.assertEqual((w["direction"], w["iif"], w["oif"]), ("input", "name:wan0", "absent"))
        self.assertEqual((w["family"], w["src"], w["sport"], w["dport"]), (6, "::1", 43000, 42000))
        self.assertEqual(w["candidate"], {"action": "permit", "index": 1})
        self.assertEqual(w["previous"], {"action": "deny", "index": None})
        self.assertEqual(model.verify(raw, reported=report), report)
        with self.assertRaises(ValueError):
            model.verify(dict(raw, current=b"[] "), reported=report)
        for patch_value in ({"direction": "output"}, {"iif": "name:lan0"}, {"sport": 43001},
                            {"candidate": {"action": "permit", "index": True}}):
            changed = deepcopy(report)
            changed["violations"]["isolation_violation"].update(patch_value)
            with self.assertRaises(ValueError):
                model.verify(raw, reported=changed)
        term = Path(report["certificate"]).read_text()
        bind = Path(report["binding"]).read_text()
        self.assertIn("context = pair 3 0", term)
        self.assertIsNone(prove.check_term(term.replace("context = pair 3 0", "context = pair 2 0"),
                                           bind, profile=True)[0])

    def test_residual_negation_and_ipv6_boundary(self):
        any_lan = dict(V6, direction="forward", iif="!zone:WAN", oif="name:wan0")
        lan = dict(any_lan, iif="zone:LAN")
        report = model.verify(inputs([any_lan], exceptions=[lan]))
        w = report["violations"]["unauthorized"]
        self.assertEqual((w["iif"], w["oif"], w["direction"]), ("other", "name:wan0", "forward"))
        self.assertEqual((w["src"], w["dst"], w["dport"]), ("::", V6["dst"][:-4], 65535))

    def test_icmp_and_order(self):
        rows = [dict(action="deny", src="0.0.0.0/0", dst="0.0.0.0/0", protocol="icmp"),
                dict(action="permit", src="::/0", dst="::/0", protocol="icmpv6",
                     direction="output", iif="absent", oif="other")]
        inv, groups = model.parse(inputs(rows, interfaces={}))
        bad, _ = model.partition(inv, groups, 5000)
        w = bad["unauthorized"]
        self.assertEqual((w["sport"], w["dport"], w["candidate"]["index"]), (0, 0, 1))
        self.assertEqual((w["direction"], w["iif"], w["oif"]), ("output", "absent", "other"))
        self.assertEqual(model.verify(inputs(rows, interfaces={}), 5000)["violations"], bad)
        deny = dict(rows[1], action="deny")
        report = model.verify(inputs([deny, *rows], management=[rows[1]], interfaces={}))
        self.assertEqual(report["violations"]["missing_management"]["candidate"], {"action": "deny", "index": 0})

    def test_malformed_suffix_and_inventory(self):
        for invalid in (dict(src="::/129"), dict(src="fe80::1%eth0/64"), dict(dst="0.0.0.0/0"),
                        dict(dport=[1, 0]), dict(sport=[False, 0]), dict(protocol="icmp"),
                        dict(direction="forward", iif="absent"), dict(direction="output", iif="!zone:LAN"),
                        dict(iif="absent", oif="absent"), dict(iif="zone:lab"), dict(oif="!name:x"),
                        dict(iif="!*"), dict(direction="local"), dict(fragment=False), dict(ct="new")):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                model.parse(inputs([V6, dict(V6, **invalid)]))
        for op in (dict(interfaces={"bad/name": "zone"}), dict(interfaces={"x": []}),
                   dict(interfaces={str(n): "LAN" for n in range(13)}), dict(nat={})):
            with self.assertRaises(ValueError):
                model.parse(inputs([], **op))
        with self.assertRaises(ValueError):
            model.parse(dict(inputs([]), candidate=b'[{"action":"permit","action":"deny"}]'))
        with self.assertRaises(ValueError):
            model.parse(inputs([V6]*257))

    def test_cli_budget_unknown(self):
        argv = ["profile.py", "examples/current.json", "examples/profile-approved.json",
                "--operator", "examples/profile-operator.json", "--budget", "1"]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(model.main(), 2)
        self.assertEqual(json.loads(out.getvalue())["status"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
