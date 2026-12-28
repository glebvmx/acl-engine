# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import execution
from execution import Program, packet
import prove


def example():
    return json.loads(Path("examples/hooks.json").read_text()), json.loads(Path("examples/hooks-query.json").read_text())


def raw(snapshot, query):
    return {"snapshot": json.dumps(snapshot).encode(), "query": json.dumps(query).encode()}


class Execution(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory(dir=".work"))
        self.enterContext(patch.object(prove, "WORK", Path(tmp)))

    def test_checked_late_drop_and_trace_integrity(self):
        data, q = example()
        inputs = raw(data, q)
        report = execution.verify(inputs)
        self.assertEqual(report["status"], "FAIL")
        trace = report["trace"]
        self.assertEqual([e["chain"] for e in trace], ["before", "early", "late", "inspect", "finish", "late"])
        self.assertEqual([e["op"] for e in trace], ["accept", "accept", "jump", "goto", "return", "drop"])
        self.assertEqual((trace[-1]["hook"], trace[-1]["priority"], trace[-1]["rule"]), ("forward", 10, 1))
        p, flow = execution.parse(inputs)
        _, keys = p.evaluate(flow)
        for verdict, bad in (("accept", keys), ("drop", keys[:-1])):
            term, binding = execution.proof(inputs, verdict, bad)
            self.assertIsNone(prove.check_term(term, binding, profile="execution")[0])
        term = Path(report["certificate"]).read_text()
        _, binding = execution.proof(raw(data, dict(q, expected="drop")), "drop", keys)
        self.assertIsNone(prove.check_term(term, binding, profile="execution")[0])

    def test_jump_resumes_in_caller(self):
        data, q = example()
        data["chains"][1]["rules"][0]["op"] = "jump"
        report = execution.verify(raw(data, q))
        self.assertEqual(report["status"], "MATCH")
        self.assertEqual([e["chain"] for e in report["trace"]][-2:], ["inspect", "after"])
        self.assertEqual(report["trace"][-2]["rule"], 1)

    def test_family_and_base_policy(self):
        data, q = example()
        p = Program(data)
        verdict, trace = p.evaluate(packet(p.inv, dict(q, src="2001:db8::1", dst="2001:db8::2")))
        self.assertEqual(verdict, "drop")
        self.assertEqual(trace[-1], ("only6", "only6", None))
        verdict, trace = p.evaluate(packet(p.inv, dict(q, iif="absent")))
        self.assertEqual(verdict, "accept")
        self.assertEqual(trace, [("send", "send", 0), ("send", "send", None), ("after", "after", None)])
        verdict, trace = p.evaluate(packet(p.inv, dict(q, oif="absent")))
        self.assertEqual(verdict, "drop")
        self.assertEqual(trace[-1], ("local", "local", None))

    def test_hook_visibility_and_continue(self):
        data, q = example()
        test = data["chains"][0]["rules"][1]["match"]
        data["chains"][4]["rules"] = [{"op": "drop", "match": test}, {"op": "continue"}]
        data["chains"][5]["rules"] = [{"op": "drop", "match": dict(test, iif="absent")}]
        data["chains"][0]["rules"] = []
        report = execution.verify(raw(data, q))
        self.assertEqual([e["op"] for e in report["trace"]], ["continue", "accept", "accept", "accept", "drop"])
        self.assertEqual(report["trace"][-1]["hook"], "postrouting")

    def test_reject_even_unreachable_errors(self):
        for bad in ({"priority": -10}, {"priority": False}, {"priority": 2**31},
                    {"policy": "return"}, {"hook": "ingress"}, {"name": "send"},
                    {"family": "arp"}, {"rules": [{"op": "dnat"}]}, {"rules": [{"op": "accept", "ct": "new"}]}):
            data, _ = example()
            data["chains"][0].update(bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                Program(data)
        for target in ("inspect", "missing", "late", "send", "alien"):
            data, _ = example()
            data["chains"].append(dict(name="alien", family="ip6", rules=[]))
            data["chains"][2]["rules"].append(dict(op="jump", target=target))
            with self.subTest(target=target), self.assertRaises(ValueError):
                Program(data)
        data, q = example()
        inv = Program(data).inv
        for patch_value in (dict(fragment=True), dict(sport=True), dict(protocol="icmp"), dict(src="::"),
                            dict(oif="name:fake"), dict(iif="absent", oif="absent")):
            with self.assertRaises(ValueError):
                packet(inv, dict(q, **patch_value))

    def test_expansion_limit(self):
        chains = [dict(name="c0", family="inet", rules=[])]
        for n in range(1, 11):
            chains.append(dict(name=f"c{n}", family="inet", rules=[dict(op="jump", target=f"c{n-1}")]*2))
        chains[-1].update(hook="input", priority=0, policy="drop")
        with self.assertRaises(execution.Exhausted):
            Program(dict(interfaces={}, chains=chains))


if __name__ == "__main__":
    unittest.main()
