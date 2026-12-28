# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prove
from netns import check_links
import translation as nat


def snapshot(case="approved"):
    return {k: Path("examples", name+".json").read_bytes() for k, name in
            (("current", "current"), ("candidate", "nat-"+case),
             ("operator", "nat-operator"), ("bindings", "nat-bindings"))}


class Translation(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir=".work"))
        self.enterContext(patch.object(prove, "WORK", Path(tmp)))

    def test_all_choices_and_reverse_proof(self):
        raw = snapshot()
        report = nat.verify(raw)
        self.assertEqual((report["status"], report["choice_count"]), ("PASS", 5))
        term = Path(report["certificate"]).read_text()
        link = Path(report["binding"]).read_text()
        for changed in (term.replace("policy_binding_1 ∷ ", ""),
                        term.replace("reply policy_binding_0 ≡", "translated policy_binding_0 ≡"),
                        term.replace("is_dnat policy_binding_0.kind ≡ true", "is_dnat policy_binding_0.kind ≡ false")):
            self.assertNotEqual(changed, term)
            self.assertIsNone(prove.check_term(changed, link, profile="translation")[0])

    def test_namespace_defaults(self):
        lo = dict(ifname="lo", link_type="loopback", address="00:00:00:00:00:00",
                  flags=["LOOPBACK"], operstate="DOWN", addr_info=[])
        tun = dict(lo, ifname="tunl0", link_type="ipip", address="0.0.0.0", flags=["NOARP"])
        check_links([lo], [], [])
        check_links([lo, tun], [], [])
        for change in (dict(ifname="eth0"), dict(link_type="veth"), dict(flags=["UP"]),
                       dict(operstate="UP"), dict(addr_info=[{}]), dict(address="192.0.2.1")):
            with self.assertRaises(RuntimeError):
                check_links([lo, dict(tun, **change)], [], [])
        with self.assertRaises(RuntimeError):
            check_links([lo, tun], [], [{"dst": "::/0"}])

    def test_second_allocation_breaks_isolation(self):
        report = nat.verify(snapshot("rejected"))
        self.assertEqual((report["status"], report["kind"], report["choice"]), ("FAIL", "dnat", 1))
        self.assertTrue(report["dnat"])
        self.assertFalse(report["reply"])
        self.assertIn("isolation_violation", report["violations"])
        self.assertEqual(report["translated"]["dport"], 42001)
        self.assertEqual(report["restored"]["src"], report["original"]["dst"])

    def test_reply_is_checked_separately(self):
        raw = snapshot()
        op = json.loads(raw["operator"])
        op["forbidden"] = [dict(op["exceptions"][0], src="192.0.2.1/32", dst="192.0.2.2/32")]
        report = nat.verify(dict(raw, operator=json.dumps(op).encode()))
        self.assertTrue(report["reply"])
        self.assertEqual(report["violations"]["isolation_violation"]["iif"], "name:wan0")

    def test_incomplete_or_ambiguous(self):
        raw = snapshot()
        for mutation in (dict(exhaustive=False), dict(addresses={}), dict(flows=[])):
            bad = dict(json.loads(raw["bindings"]), **mutation)
            with self.assertRaises(ValueError):
                nat.parse(dict(raw, bindings=json.dumps(bad).encode()))
        for change in (dict(targets=[]), dict(kind="twice"), dict(dport=True), dict(random=True),
                       dict(targets=[{"address": "192.0.2.1", "port": 42001}])):
            data = json.loads(raw["bindings"])
            data["flows"][0].update(change)
            with self.assertRaises(ValueError):
                nat.parse(dict(raw, bindings=json.dumps(data).encode()))
        data = json.loads(raw["bindings"])
        data["flows"][0]["targets"] *= 2
        with self.assertRaises(ValueError):
            nat.parse(dict(raw, bindings=json.dumps(data).encode()))


if __name__ == "__main__":
    unittest.main()
