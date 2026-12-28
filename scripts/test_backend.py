# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

import backend
import nft_policy as nft
from proof_case import ProofCase
import prove


class Backend(ProofCase):
    def setUp(self):
        super().setUp()
        parent = os.readlink("/proc/self/ns/net")
        self.child = self.resources.enter_context(subprocess.Popen(
            ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
             "-BEs", "scripts/backend_netns.py", parent], text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
        self.addCleanup(self.child.stdin.close)
        udp = dict(src="10.0.0.0/8", dst="192.0.2.0/24", protocol="udp", action="deny",
                   sport=[0, 65535], dport=[1000, 2000])
        icmp = dict(src="192.0.2.1/32", dst="192.0.2.0/24", protocol="icmp", action="deny")
        self.before = [udp, icmp]
        self.after = [*self.before, *json.loads(Path("examples/approved.json").read_bytes())]
        self.rollback = nft.encode(self.before)
        self.inputs = {"current": json.dumps(self.before).encode(), "candidate": json.dumps(self.after).encode(),
                       "operator": Path("examples/operator.json").read_bytes(), "running": self.live(self.rollback)}

    def live(self, batch=None, *, expect=True):
        doc = {"op": "read"} if batch is None else {"op": "apply", "batch": batch.decode()}
        print(json.dumps(doc), file=self.child.stdin, flush=True)
        response = json.loads(self.child.stdout.readline())
        self.assertEqual(response["ok"], expect)
        return response["live"].encode()

    def test_atomic_approval_and_rollback(self):
        start = time.monotonic()
        decision = backend.verify(self.inputs, 7)
        self.assertEqual(decision.report["status"], "PASS")
        print(f"Backend proof {len(self.before)} -> {len(self.after)} in {time.monotonic()-start:.3f}s", flush=True)
        approval = decision.approval
        with self.assertRaises(TypeError):
            copy.copy(approval)
        live = dict(self.inputs, running=self.live())

        def request(_):
            try:
                return approval.consume(live, 7, decision.report)
            except ValueError:
                return None

        with ThreadPoolExecutor(2) as workers:
            answers = list(workers.map(request, range(2)))
        self.assertEqual(answers.count(None), 1)
        batch = next(x for x in answers if x is not None)
        self.assertEqual(backend.decode(batch, listing=False), self.after)
        broken = json.loads(batch)
        broken["nftables"][-1]["add"]["rule"]["chain"] = "missing"
        self.assertEqual(self.live(json.dumps(broken).encode(), expect=False), live["running"])
        with self.assertRaises(ValueError):
            backend.check_readback(batch, live["running"])
        backend.check_readback(batch, self.live(batch))
        backend.check_readback(self.rollback, self.live(self.rollback))
        with self.assertRaises(ValueError):
            approval.consume(live, 7, decision.report)

    def test_receipt_freshness_and_evidence(self):
        for kind in ("generation", "kernel", "report", "proof"):
            with self.subTest(kind=kind):
                decision = backend.verify(self.inputs, 7)
                receipt = copy.deepcopy(decision.report)
                live = self.inputs.copy()
                if kind == "kernel":
                    live["running"] = self.live(nft.encode(self.after))
                    self.assertNotEqual(self.inputs["running"], live["running"])
                    self.inputs["running"] = self.live(self.rollback)
                if kind == "report":
                    del receipt["components"]["profile_sha256"]
                if kind == "proof":
                    (prove.WORK/(receipt["proof_sha256"]["binding"]+".antt")).unlink()
                with self.assertRaises(ValueError):
                    decision.approval.consume(live, 8 if kind == "generation" else 7, receipt)
                with self.assertRaises(ValueError):
                    decision.approval.consume(self.inputs, 7, decision.report)

    def test_budget_failure_and_mismatch(self):
        with self.assertRaises(backend.Exhausted):
            backend.verify(self.inputs, 7, 1)
        with self.assertRaises(ValueError):
            backend.verify(dict(self.inputs, current=b"[]"), 7)
        empty = dict(exceptions=[], management=[], forbidden=[])
        rejected = backend.verify(dict(self.inputs, operator=json.dumps(empty).encode()), 7)
        self.assertEqual(rejected.report["status"], "FAIL")
        self.assertIsNone(rejected.approval)

    def test_strict_import(self):
        def live_rows():
            return json.loads(self.inputs["running"])["nftables"]

        for mutation in ("policy", "counter", "handle", "expression", "other", "verdict", "mask"):
            rows = live_rows()
            if mutation == "policy":
                rows[2]["chain"]["policy"] = "accept"
            elif mutation == "counter":
                rows[4]["rule"]["expr"][-2]["counter"]["packets"] = False
            elif mutation == "handle":
                rows[4]["rule"]["handle"] = rows[3]["rule"]["handle"]
            elif mutation == "expression":
                rows[4]["rule"]["expr"].insert(0, {"ct": "state"})
            elif mutation == "other":
                rows.append({"table": {"name": "unknown"}})
            elif mutation == "verdict":
                rows[4]["rule"]["expr"][-1] = {"goto": "extra"}
            else:
                rows[3]["rule"]["expr"][0]["match"]["left"]["&"][1] = 16383.0
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                backend.verify(dict(self.inputs, running=json.dumps({"nftables": rows}).encode()), 7)

    def test_swapped_decoded_rules_do_not_prove(self):
        raw = {k: v for k, v in self.inputs.items() if k != "running"}
        result, term = backend.certificate(self.before, self.after, json.loads(raw["operator"]))
        link = backend.input_model.binding(raw, result)
        swapped = backend.attach(link, self.before, list(reversed(self.after)))
        self.assertIsNone(prove.check_term(term, swapped, profile="backend")[0])


if __name__ == "__main__":
    unittest.main()
