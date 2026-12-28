# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prove
import tracking


def snapshot(case):
    return {k: Path(f"examples/tracking-{v}.json").read_bytes()
            for k, v in (("current", "current"), ("candidate", case), ("operator", "operator"))}


class Tracking(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir=".work"))
        self.enterContext(patch.object(prove, "WORK", Path(tmp)))

    def test_cover_every_observation(self):
        report = tracking.verify(snapshot("approved"))
        self.assertEqual(report["status"], "PASS")
        cert = Path(report["certificate"]).read_text()
        binding = Path(report["binding"]).read_text()
        self.assertIn("snapshot_established_reply_safe", cert)
        bad = cert.replace(" snapshot_established_reply_safe ", " snapshot_new_safe ")
        self.assertNotEqual(cert, bad)
        self.assertIsNone(prove.check_term(bad, binding, profile="tracking")[0])

    def test_existing_session_and_stale_inputs(self):
        raw = snapshot("rejected")
        report = tracking.verify(raw)
        self.assertEqual((report["status"], report["view"]), ("FAIL", "established_reply"))
        w = report["violations"]["missing_management"]
        self.assertEqual((w["iif"], w["oif"]), ("name:wan0", "name:lan0"))
        self.assertEqual((w["previous"]["action"], w["candidate"]["action"]), ("permit", "deny"))
        # A change in another view still invalidates the binding.
        rows = json.loads(raw["candidate"])
        rows["invalid"] = rows["established_original"]
        raw["candidate"] = json.dumps(rows).encode()
        bad = tracking.binding(raw, report["view"], report["violations"])
        self.assertIsNone(prove.check_term(Path(report["certificate"]).read_text(), bad, profile="tracking")[0])

    def test_new_and_related_cannot_gain_access(self):
        for view in ("new", "related_original", "related_reply", "invalid"):
            raw = snapshot("approved")
            rows = json.loads(raw["candidate"])
            rows[view] = rows["established_reply"]
            raw["candidate"] = json.dumps(rows).encode()
            _, failed, violations = tracking.check(raw, 100000)
            self.assertEqual(failed, view)
            self.assertIn("unauthorized", violations)
            if view == "new":
                self.assertIn("isolation_violation", violations)

    def test_assumptions_and_limits(self):
        raw = snapshot("approved")
        for key, value in (("helpers", ["ftp"]), ("existing", "ignore"), ("expiry", "never"),
                           ("untracked", "allow"), ("offload", "enabled")):
            op = json.loads(raw["operator"])
            op["assumptions"][key] = value
            with self.assertRaises(ValueError):
                tracking.parse(dict(raw, operator=json.dumps(op).encode()))
        for key in ("current", "candidate", "operator"):
            obj = json.loads(raw[key])
            del obj["assumptions" if key == "operator" else "invalid"]
            with self.assertRaises(ValueError):
                tracking.parse(dict(raw, **{key: json.dumps(obj).encode()}))
        with self.assertRaises(tracking.Exhausted):
            tracking.check(raw, 6)


if __name__ == "__main__":
    unittest.main()
