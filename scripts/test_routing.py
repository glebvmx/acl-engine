# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prove
import routing


def snapshot(case="primary"):
    return {k: Path("examples", v+".json").read_bytes() for k, v in
            (("current", "current"), ("candidate", "route-candidate"), ("operator", "route-operator"),
             ("routes", "route-"+case), ("query", "query-"+case))}


def pin(raw, doc):
    raw["routes"] = json.dumps(doc).encode()
    q = json.loads(raw["query"])
    q["route_sha256"] = prove.digest(raw["routes"])
    raw["query"] = json.dumps(q).encode()


class Routing(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir=".work"))
        self.enterContext(patch.object(prove, "WORK", Path(tmp)))

    def test_fallback(self):
        for case, name, count in (("primary", "tun0", 0), ("backup", "tun1", 1), ("fallback", "wan0", 2)):
            report = routing.verify(snapshot(case))
            self.assertEqual(report["paths"][0]["oif"], "name:"+name)
            self.assertEqual(len(report["skipped_down"]), count)
            if case == "fallback":
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["violating_output"], "name:wan0")
                self.assertIn("isolation_violation", report["violations"])
            else:
                self.assertEqual(report["status"], "PASS")

    def test_all_multipath_outputs(self):
        raw = snapshot()
        doc = json.loads(raw["routes"])
        doc["routes"][2]["via"] = ["tun0", "tun1"]
        pin(raw, doc)
        ok = routing.verify(raw)
        self.assertEqual(ok["status"], "PASS")
        self.assertEqual(len(ok["paths"]), 2)
        term = Path(ok["certificate"]).read_text()
        bad = term.replace("lookup policy_flow policy_table ≡ 3 ∷ 4 ∷ []", "lookup policy_flow policy_table ≡ 3 ∷ []")
        self.assertNotEqual(term, bad)
        link = Path(ok["binding"]).read_text()
        self.assertIsNone(prove.check_term(bad, link, profile="routing")[0])
        doc["routes"][2]["via"].append("wan0")
        pin(raw, doc)
        failed = routing.verify(raw)
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual(failed["violating_output"], "name:wan0")

    def test_local_and_ipv6(self):
        raw = snapshot()
        q = json.loads(raw["query"])
        q["packet"]["dst"] = "192.0.2.1"
        raw["query"] = json.dumps(q).encode()
        self.assertEqual(routing.verify(raw)["paths"], [{"kind": "local", "oif": "absent"}])
        q["packet"].update(src="2001:db8::1", dst="2001:db8::2")
        raw["query"] = json.dumps(q).encode()
        doc = json.loads(raw["routes"])
        doc["routes"].append(dict(prefix="::/0", metric=5, via=["tun1"]))
        pin(raw, doc)
        self.assertEqual(routing.verify(raw)["paths"][0]["oif"], "name:tun1")

    def test_reject_missing_stale_and_ties(self):
        raw = snapshot()
        with self.assertRaises(ValueError):
            routing.parse(dict(raw, routes=raw["routes"]+b" "))
        for key in ("complete", "links", "routes", "ties", "generation", "unknown"):
            doc = json.loads(snapshot()["routes"])
            if key == "ties":
                doc["routes"].append(doc["routes"][1])
            elif key == "generation":
                doc[key] += 1
            elif key == "unknown":
                doc["routes"][1]["via"] = ["vpn"]
            elif key == "routes":
                doc["routes"] = []
            else:
                del doc[key]
            pin(raw, doc)
            with self.subTest(key=key), self.assertRaises(ValueError):
                routing.verify(raw)


if __name__ == "__main__":
    unittest.main()
