# SPDX-License-Identifier: Apache-2.0
"""Proof checks run under verify.sh's workspace lock."""
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from certificate import certificate, example
import prove
from prove import check_term
from input_model import binding
from acl_diff import Exhausted, MAX_RULES
from scale import edge_in
from shadow import check_rule

EMPTY = {"exceptions": [], "management": [], "forbidden": []}
DNS = {"protocol": "udp", "src": "0.0.0.0/0", "dst": "255.255.255.255/32",
       "sport": [65535, 65535], "dport": [53, 53], "action": "permit"}
PING = {"protocol": "icmp", "src": "192.0.2.5/24", "dst": "0.0.0.0/0", "action": "permit"}
SSH = {"protocol": "tcp", "src": "0.0.0.0/0", "dst": "192.0.2.2/32",
       "sport": [0, 65535], "dport": [22, 22], "action": "permit"}


def snapshot(a, b, guard):
    return {name: json.dumps(rules).encode() for name, rules in
            (("current", a), ("candidate", b), ("operator", guard))}


def checked(a, b, guard):
    report, term = certificate(a, b, guard)
    return report, term, binding(snapshot(a, b, guard), report)


class Certificates(unittest.TestCase):
    def test_snapshot_boundaries(self):
        docs = snapshot([], [SSH], EMPTY)
        raw = {key: base64.b64encode(val).decode("ascii") for key, val in docs.items()}
        wire = json.dumps(raw).encode()
        decoded = prove.snapshot_inputs(BytesIO(wire))
        self.assertEqual({key: val[0] for key, val in decoded.items()}, docs)
        for bad in (wire[:-1], wire+b"{}", b'{"current":"W10=",'+wire[1:],
                    b'{"current":"W10="}', json.dumps(dict(raw, extra="")).encode(),
                    json.dumps(dict(raw, candidate="not base64")).encode(),
                    json.dumps(dict(raw, operator=None)).encode(),
                    json.dumps(dict(raw, candidate=base64.b64encode(b" "*(1<<20)+b"[]").decode())).encode(),
                    b" "*(4*(1<<20)+129)):
            with self.assertRaises(ValueError):
                prove.snapshot_inputs(BytesIO(bad))

    def test_timeout_stops_child_before_unlock(self):
        with TemporaryDirectory(dir=".work") as scratch, patch.object(prove, "WORK", Path(scratch)):
            root = Path(scratch)
            # A shell-only kill would let this worker write after the timeout.
            command = ["bash", "-c", 'touch "$1/start"; (sleep 0.6; touch "$1/late") & wait',
                       "check", scratch]
            def slow_check(*args, **kwargs):
                return prove.run_check(command, timeout=0.3)

            with patch.object(prove, "check_term", slow_check), self.assertRaises(subprocess.TimeoutExpired):
                prove.checked_evidence("", "", {})
            self.assertTrue((root / "start").exists())
            with (root / "verify.lock").open("a") as lock:
                prove.fcntl.flock(lock, prove.fcntl.LOCK_EX | prove.fcntl.LOCK_NB)
                time.sleep(0.5)
                self.assertFalse((root / "late").exists())

    def test_fifo_input_rejected(self):
        with TemporaryDirectory(dir=".work") as scratch:
            path = Path(scratch) / "fifo"
            os.mkfifo(path)
            with self.assertRaisesRegex(ValueError, "regular file"):
                prove.read_input(path)

    def accepted(self, term, link):
        digest, log = check_term(term, link)
        self.assertIsNotNone(digest, log.decode(errors="replace")[-1800:])

    def rejected(self, term, link, expected):
        digest, log = check_term(term, link)
        self.assertIsNone(digest)
        self.assertIn(b"Certificate.antt:", log)
        self.assertIn(expected.encode(), log)
        self.assertIn(b"found 1 error", log)

    def test_checked_sources_match_json(self):
        for filename, module in (("approved.json", "Certificate"), ("candidate.json", "Counterexample")):
            self.assertEqual(example(filename), Path(f"checks/proofs/{module}.antt").read_text())
            raw = {key: (Path("examples") / name).read_bytes() for key, name in
                   (("current", "current.json"), ("candidate", filename), ("operator", "operator.json"))}
            report, _ = certificate(*(json.loads(val) for val in raw.values()))
            source = "Binding" if module == "Certificate" else "CounterexampleBinding"
            self.assertEqual(binding(raw, report, module), Path(f"checks/proofs/{source}.antt").read_text())

    def test_missing_split(self):
        term = re.sub(r"(?m)^tcp = .*", "tcp = leaf", example("approved.json"))
        self.rejected(term, Path("checks/proofs/Binding.antt").read_text(), "false ≡ true")

    def test_false_claim_despite_complete_partition(self):
        any_tcp = dict(SSH, dst="0.0.0.0/0", dport=[0, 65535])
        _, approved = certificate([], [any_tcp], dict(EMPTY, exceptions=[any_tcp]))
        forged = re.sub(r"(?s)  exceptions = .*?;\n  management", "  exceptions = [];\n  management", approved)
        self.assertIn("tcp = leaf", forged)
        link = binding(snapshot([], [any_tcp], EMPTY), {"status": "PASS", "violations": {}})
        self.rejected(forged, link, "false ≡ true")

    def test_forged_index(self):
        term = example("candidate.json").replace("index = some 0", "index = some 1")
        raw = {name: Path(f"examples/{name}.json").read_bytes()
               for name in ("current", "candidate", "operator")}
        report, _ = certificate(*(json.loads(val) for val in raw.values()))
        self.rejected(term, binding(raw, report), "unauthorized_candidate")

    def test_mismatched_witness_report(self):
        # Only the output JSON changes. Keep the valid AnTT certificate intact.
        for field in ("packet", "previous", "candidate"):
            def changed(*args):
                report, term = certificate(*args)
                w = report["violations"]["unauthorized"]
                if field == "packet":
                    w["dport"] += 1
                elif field == "previous":
                    w["previous"]["action"] = "permit"
                else:
                    w["candidate"]["index"] = 47
                return report, term

            args = ["prove.py", "examples/current.json", "examples/candidate.json",
                    "--operator", "examples/operator.json"]
            with (self.subTest(field=field), TemporaryDirectory(dir=".work") as scratch,
                  patch.object(prove, "WORK", Path(scratch)), patch.object(sys, "argv", args),
                  patch.object(prove, "certificate", changed), redirect_stdout(StringIO()) as output):
                self.assertEqual(prove.main(), 2)
                self.assertEqual(json.loads(output.getvalue())["status"], "UNKNOWN")
                log = (Path(scratch) / "proof-error.log").read_text()
                self.assertIn("Binding.antt:", log)
                self.assertIn("submitted_unauthorized_" + field, log)

    def test_three_protocols(self):
        block = dict(SSH, src="10.0.0.0/8", action="deny")
        policy = [block, SSH, DNS, PING]
        guard = dict(EMPTY, management=[DNS, PING], forbidden=[dict(block, action="permit")])
        report, term, link = checked([SSH, DNS, PING], policy, guard)
        self.assertEqual(report["status"], "PASS")
        self.accepted(term, link)

    def test_all_violation_types(self):
        report, term, link = checked([PING], [dict(PING, action="deny"), DNS],
                                   dict(EMPTY, management=[PING], forbidden=[DNS]))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(set(report["violations"]),
                         {"unauthorized", "missing_management", "isolation_violation"})
        self.accepted(term, link)

    def test_mismatched_documents(self):
        # This certificate is valid on its own. These inputs must never inherit it.
        deny = dict(DNS, action="deny")
        guard = dict(EMPTY, exceptions=[DNS], management=[PING], forbidden=[SSH])
        report, term, link = checked([PING], [deny, DNS, PING], guard)
        self.assertEqual(report["status"], "PASS")
        self.accepted(term, link)
        cases = [
            ("order", [PING], [DNS, deny, PING], guard),
            ("old", [], [deny, DNS, PING], guard),
            ("drop shadow", [PING], [deny, PING], guard),
            ("operator", [PING], [deny, DNS, PING], dict(guard, exceptions=[SSH], forbidden=[DNS])),
            ("port", [PING], [dict(deny, dport=[53, 54]), DNS, PING], guard),
            ("prefix", [PING], [deny, DNS, dict(PING, src="192.0.2.5/25")], guard),
            ("action", [PING], [deny, DNS, dict(PING, action="deny")], guard),
            ("protocol", [PING], [deny, dict(DNS, protocol="tcp"), PING], guard),
        ]
        for name, a, b, operator in cases:
            with self.subTest(name=name):
                changed = binding(snapshot(a, b, operator), report)
                result, log = check_term(term, changed)
                self.assertIsNone(result)
                self.assertIn(b"Binding.antt:", log)
                self.assertIn(b"bound = (refl, refl)", log)

    def test_cli_rejects_proof_for_different_input(self):
        # Simulate an analyzer that proves the permitted /32 in place of the proposed /24.
        def wrong_policy(current, candidate, operator, budget):
            return certificate(current, operator["exceptions"], operator, budget)

        args = ["prove.py", "examples/current.json", "examples/candidate.json",
                "--operator", "examples/operator.json"]
        output = StringIO()
        with TemporaryDirectory(dir=".work") as scratch:
            with (patch.object(prove, "WORK", Path(scratch)), patch.object(sys, "argv", args),
                  patch.object(prove, "certificate", wrong_policy), redirect_stdout(output)):
                self.assertEqual(prove.main(), 2)
            report = json.loads(output.getvalue())
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertNotIn("certificate", report)
            self.assertNotIn("binding", report)
            message = (Path(scratch) / "proof-error.log").read_text()
            self.assertIn("Binding.antt:", message)
            self.assertIn("bound = (refl, refl)", message)

    def test_equivalent_spellings(self):
        # Nonzero host bits and escaped JSON characters must preserve meaning.
        report, term = certificate([PING], [PING], EMPTY)
        encoded = snapshot([dict(PING, src="192.0.2.255/24")], [PING], EMPTY)
        encoded["candidate"] = encoded["candidate"].replace(b"icmp", br"\u0069cmp")
        self.accepted(term, binding(encoded, report))

    def test_all_prefixes(self):
        rules = [dict(SSH, src=f"203.0.113.253/{i}", dst=f"192.0.2.193/{32-i}") for i in range(33)]
        report, term, link = checked([], rules, EMPTY)
        self.assertEqual(report["status"], "FAIL")
        self.accepted(term, link)

    def test_invalid_action_even_when_deny_matches_default(self):
        report, term = certificate([], [dict(SSH, action="deny")], EMPTY)
        link = binding(snapshot([], [dict(SSH, action="reject")], EMPTY), report)
        result, log = check_term(term, link)
        self.assertIsNone(result)
        self.assertIn(b"Binding.antt:", log)
        self.assertIn("false ≡ true".encode(), log)

    def test_invalid_submitted_values(self):
        report, _ = certificate([], [], EMPTY)
        for bad in [b'[{"src":"x","src":"y"}]', b'[{"src":22}]',
                    b'[{"src":"bad"}]', b'{"current": []}']:
            with self.assertRaises(ValueError):
                binding(dict(snapshot([], [], EMPTY), candidate=bad), report)
        for bad in [dict(SSH, src='a"b'), dict(SSH, protocol="tcp\n"), dict(SSH, sport=[False, 1])]:
            with self.assertRaises(ValueError):
                binding(snapshot([], [bad], EMPTY), report)

    def test_edge_in(self):
        docs = edge_in()
        old, good, bad, guard = (docs[k] for k in ("current", "approved", "rejected", "operator"))
        self.assertEqual((len(old), len(good), len(bad)), (128, 131, 131))
        self.assertEqual([i for i in range(131) if good[i] != bad[i]], [46])
        with self.assertRaises(Exhausted):
            certificate(old, good, guard, budget=10000)
        result, term, link = checked(old, good, guard)
        self.assertEqual(result["status"], "PASS")
        self.accepted(term, link)
        changed = binding(snapshot(old, bad, guard), result)
        digest, log = check_term(term, changed)
        self.assertIsNone(digest)
        self.assertIn(b"Binding.antt:", log)
        self.assertIn(b"bound = (refl, refl)", log)
        with patch("certificate.partition", side_effect=AssertionError("unexpected traversal")):
            result, term = certificate(old, bad, guard, budget=10000)
        self.assertEqual(set(result["violations"]), {"isolation_violation"})
        w = result["violations"]["isolation_violation"]
        self.assertEqual((w["src"], w["dst"], w["protocol"], w["dport"]),
                         ("192.168.50.17", "10.0.0.5", "tcp", 22))
        self.assertEqual(w["previous"], {"action": "deny", "index": None})
        self.assertEqual(w["candidate"], {"action": "permit", "index": 46})
        self.accepted(term, binding(snapshot(old, bad, guard), result))
        with self.assertRaises(ValueError):
            certificate(old, bad + [dict(SSH, dport=[443, 22])], guard)

    def test_shadowed_suffix_needs_no_cut(self):
        deny = dict(SSH, dst="0.0.0.0/0", dport=[0, 65535], action="deny")
        report, term, link = checked([], [deny, SSH], EMPTY)
        self.assertEqual(report["status"], "PASS")
        self.assertIn("tcp = leaf", term)
        self.accepted(term, link)
        # A later unconditional deny cannot hide an earlier partial permit.
        report, term, link = checked([], [SSH, deny], EMPTY)
        self.assertEqual(report["violations"]["unauthorized"]["candidate"]["index"], 0)
        self.accepted(term, link)
        with self.assertRaises(ValueError):
            certificate([], [deny, dict(SSH, src="0.0.0.0/33")], EMPTY)

    def test_partial_exception_requires_split(self):
        # The first permitted address is authorized. Only a later one refutes the change.
        two = dict(SSH, dst="192.0.2.2/31")
        report, term, link = checked([], [two], dict(EMPTY, exceptions=[SSH]))
        self.assertEqual(report["violations"]["unauthorized"]["dst"], "192.0.2.3")
        self.accepted(term, link)

    def compare_access(self, a, b, expected, *options):
        with TemporaryDirectory(dir=".work") as scratch:
            current, candidate = (Path(scratch) / name for name in ("current", "candidate"))
            current.write_text(json.dumps(a))
            candidate.write_text(json.dumps(b))
            output = StringIO()
            args = ["prove.py", str(current), str(candidate), "--equivalent", *options]
            with (patch.object(prove, "WORK", Path(scratch)), patch.object(sys, "argv", args),
                  redirect_stdout(output)):
                code = prove.main()
            report = json.loads(output.getvalue())
            self.assertEqual(report["status"], expected, report)
            self.assertEqual(code, {"EQUIVALENT": 0, "DIFFERENT": 1, "UNKNOWN": 2}[expected])
            if expected == "UNKNOWN":
                self.assertEqual(set(report), {"status", "reason"})
                return
            self.assertEqual(report["input_sha256"], {"current": prove.digest(current.read_bytes()),
                                                     "candidate": prove.digest(candidate.read_bytes())})
            link = Path(report["binding"]).read_text()
            self.assertIn("pub same :" if code == 0 else "pub different :", link)
            return report["changes"]

    def test_equivalent_access(self):
        split = [dict(PING, src=f"192.0.2.{n}/25") for n in (0, 128)]
        # Keep every permit while changing the winning rule indices.
        self.assertEqual(self.compare_access([PING, DNS], [DNS, *split], "EQUIVALENT"), {})
        self.assertEqual(self.compare_access([dict(SSH, action="deny")], [], "EQUIVALENT"), {})

    def test_inequivalent_access(self):
        deny = dict(SSH, action="deny")
        for a, b, direction in (([deny, SSH], [SSH, deny], "added"),
                                ([SSH, deny], [deny, SSH], "removed")):
            change = self.compare_access(a, b, "DIFFERENT")
            self.assertEqual(set(change), {direction})
            self.assertEqual(change[direction]["previous"], {"action": a[0]["action"], "index": 0})
            self.assertEqual(change[direction]["candidate"], {"action": b[0]["action"], "index": 0})

    def test_inconclusive_comparison(self):
        self.compare_access([SSH], [SSH], "UNKNOWN", "--budget", "1")
        self.compare_access([], [dict(SSH, dport=[23, 22])], "UNKNOWN")
        for a, b in ((MAX_RULES + 1, 0), (0, MAX_RULES + 1)):
            self.compare_access([SSH] * a, [SSH] * b, "UNKNOWN")
        args = ["prove.py", "a", "b", "--equivalent", "--operator", "guard"]
        with (patch.object(sys, "argv", args), redirect_stderr(StringIO()),
              self.assertRaises(SystemExit) as err):
            prove.main()
        self.assertEqual(err.exception.code, 2)

    def test_full_size_equivalence(self):
        for size in (705, MAX_RULES):
            docs = edge_in(size)
            old = docs["current"]
            self.compare_access(old, old, "EQUIVALENT", "--budget", "5000000")
            change = self.compare_access(old, docs["approved"], "DIFFERENT", "--budget", "5000000")
            self.assertTrue(change)
        self.compare_access(old, old, "UNKNOWN", "--budget", "100")
        with self.assertRaisesRegex(ValueError, "derives its own constraints"):
            certificate(old, old, EMPTY, equivalent=True)

    def test_operator_approval_cannot_prove_equivalence(self):
        report, term = certificate([], [SSH], dict(EMPTY, exceptions=[SSH]))
        self.assertEqual(report["status"], "PASS")
        raw = {"current": b"[]", "candidate": json.dumps([SSH]).encode()}
        link = binding(raw, report, equivalent=True)
        digest, log = check_term(term, link)
        self.assertIsNone(digest)
        self.assertIn(b"Binding.antt:", log)
        self.assertIn(b"bound = (refl, refl)", log)

    def test_shadow_certificates(self):
        path = Path("examples/shadow.json")
        with TemporaryDirectory(dir=".work") as scratch, patch.object(prove, "WORK", Path(scratch)):
            for i, status in enumerate(("NONE", "PARTIAL", "FULL", "NONE")):
                report = check_rule(path, i, 10000)
                self.assertEqual((report["index"], report["status"]), (i, status))
                self.assertEqual(report["input_sha256"], {"acl": prove.digest(path.read_bytes())})
                link = Path(report["binding"]).read_text()
                term = Path(report["certificate"]).read_text()
                if status == "PARTIAL":
                    w = report["witnesses"]
                    self.assertEqual(w["blocked"]["src"], "198.51.100.0")
                    self.assertEqual(w["live"]["src"], "198.51.100.128")
                    # Claim that the exposed packet was also blocked.
                    forged = re.sub(r"blocked = record .*", "blocked = unauthorized_packet", link)
                elif status == "FULL":
                    self.assertIn("pub removable : Equivalent", link)
                    forged = link.replace("count selected.prefix ≡ 2", "count selected.prefix ≡ 1")
                else:
                    continue
                self.assertNotEqual(forged, link)
                digest, log = check_term(term, forged, shadow=True)
                self.assertIsNone(digest)
                self.assertIn(b"Binding.antt:", log)

    def test_joint_shadow_and_bounds(self):
        # Two disjoint predecessors cover the target together, including a deny.
        rows = [dict(PING, src="192.0.2.0/25", action="deny"),
                dict(PING, src="192.0.2.128/25"), PING, DNS]
        with TemporaryDirectory(dir=".work") as scratch, patch.object(prove, "WORK", Path(scratch)):
            path = Path(scratch) / "rules"
            path.write_text(json.dumps(rows))
            self.assertEqual(check_rule(path, 2, 10000)["status"], "FULL")
            self.compare_access(rows, rows[:2] + rows[3:], "EQUIVALENT")
            with self.assertRaises(Exhausted):
                check_rule(path, 2, 1)
            for index in (-1, len(rows)):
                with self.assertRaises(ValueError):
                    check_rule(path, index, 10000)
            path.write_text(json.dumps(rows + [dict(SSH, sport=[1, 0])]))
            with self.assertRaises(ValueError):
                check_rule(path, 2, 10000)

    def test_limits(self):
        with self.assertRaises(Exhausted):
            certificate([], [SSH], EMPTY, budget=1)
        result, _ = certificate([SSH] * MAX_RULES, [SSH] * MAX_RULES, dict(EMPTY, exceptions=[SSH] * 64))
        self.assertEqual(result["status"], "PASS")
        with self.assertRaisesRegex(Exhausted, "certificate rule limit"):
            certificate([SSH] * MAX_RULES, [SSH] * MAX_RULES, dict(EMPTY, exceptions=[SSH] * 65))
        with patch("certificate.MAX_LEAVES", 3), self.assertRaisesRegex(Exhausted, "leaf limit"):
            certificate([], [dict(SSH, action="deny")], EMPTY)
        with self.assertRaises(ValueError):
            certificate([], [dict(DNS, protocol="gre")], EMPTY)


if __name__ == "__main__":
    unittest.main()
