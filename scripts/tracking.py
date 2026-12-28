# SPDX-License-Identifier: Apache-2.0
"""Check a policy change across all supported connection observations."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys

from acl_diff import decode_input, Exhausted, MAX_BUDGET, read_input, SETS
import profile
from prove import cancel_check, checked_evidence, digest

VIEWS = ("new", "established_original", "established_reply", "related_original", "related_reply", "invalid")
ASSUMPTIONS = {"observation": "after-tracking", "existing": "include", "expiry": "possible",
               "helpers": [], "untracked": "excluded", "offload": "excluded", "related": "icmp-errors"}
IMPORTS = profile.IMPORTS + """from Rattle.check_acl.crate.proofs.Tracking use
  Snapshot, All, cover, initial, established_original, established_reply, related_original, related_reply, invalid
"""


def parse(raw):
    docs = {k: decode_input(v)[1] for k, v in raw.items()}
    op = docs["operator"]
    if (type(op) is not dict or set(op) != {"interfaces", "assumptions", *SETS}
            or op["assumptions"] != ASSUMPTIONS):
        raise ValueError("missing or unsupported tracking assumptions")
    groups = [docs["current"], docs["candidate"], *(op[k] for k in SETS)]
    if any(type(g) is not dict or set(g) != set(VIEWS) for g in groups):
        raise ValueError("all six tracking views are required")
    rows = [g[v] for g in groups for v in VIEWS]
    if any(type(rs) is not list for rs in rows) or sum(map(len, rows)) > profile.MAX_ENTRIES:
        raise ValueError("expected at most 256 rules total")
    inv = profile.Inventory.parse(op["interfaces"])
    return inv, {v: [[profile.parse_entry(i, r, inv) for i, r in enumerate(g[v])]
                     for g in groups] for v in VIEWS}


def document(inv, views, name, raw):
    lines, fields = [], []
    for v in VIEWS:
        key = name+"_"+v
        lines.append(profile.policy_term(inv, views[v], key))
        fields.append(f"on_{v} = {key}")
        lines.append(f"pub valid_{key} : valid {key} ≡ true\nvalid_{key} = refl")
    hashes = " ∷ ".join([*(json.dumps(digest(raw[k])) for k in ("current", "candidate", "operator")), "[]"])
    lines.append(f"abbrev pub {name}_hashes : List String\n{name}_hashes = {hashes}")
    lines.append(f"abbrev pub {name} : Snapshot\n{name} = record {{ " + "; ".join(fields) + " }")
    return "\n".join(lines)+"\n"


def check(raw, budget):
    inv, views = parse(raw)
    if type(budget) is not int or not len(VIEWS) <= budget <= MAX_BUDGET:
        raise ValueError("invalid budget or insufficient work for six views")
    claim = IMPORTS + document(inv, views, "snapshot", raw)
    certificates = []
    for v in VIEWS:
        violations, table = profile.partition(inv, views[v], budget//len(VIEWS))
        if violations:
            body = profile.refutation(inv, views[v], violations, policy="snapshot_"+v)
            claim += body + "pub rejected : All snapshot → ⊥\n"
            tag = "initial" if v == "new" else v
            claim += f"rejected proof = unsafe (proof {tag})\n"
            return claim, v, violations
        certificates.append(profile.certify_table(inv, table, policy="snapshot_"+v, prefix="snapshot_"+v+"_"))
    claim += "".join(certificates)
    claim += "pub preserved : All snapshot\npreserved = cover snapshot "
    claim += " ".join(f"snapshot_{v}_safe" for v in VIEWS)+"\n"
    return claim, None, {}


def binding(raw, failed, violations):
    inv, views = parse(raw)
    symbols = "rejected, context, witness" if failed else "preserved"
    link = IMPORTS + ("from Rattle.check_acl.crate.proofs.Certificate use "
                      f"snapshot, snapshot_hashes, snapshot_new_links, snapshot_new_zones, {symbols}\n")
    link += document(inv, views, "submitted", raw)
    for suffix in ("", "_hashes", "_new_links", "_new_zones"):
        link += f"pub bound{suffix} : submitted{suffix} ≡ snapshot{suffix}\nbound{suffix} = refl\n"
    if failed:
        link += profile.witness_binding(inv, views[failed], violations, "submitted_"+failed)
        link += "pub refused : All submitted → ⊥\nrefused = rejected\n"
    else:
        link += "pub approved : All submitted\napproved = preserved\n"
    return link


def verify(raw, budget=1_000_000):
    term, failed, violations = check(raw, budget)
    link = binding(raw, failed, violations)
    evidence = checked_evidence(term, link, raw, profile="tracking")
    return {"schema": "tracking/v1", "status": "FAIL" if failed else "PASS",
            "view": failed, "violations": violations, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator", type=Path, required=True)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        result = verify({k: read_input(getattr(args, k))[0] for k in ("current", "candidate", "operator")},
                        args.budget)
    except (ValueError, Exhausted, OSError, RecursionError, subprocess.TimeoutExpired) as exc:
        result = {"status": "UNKNOWN", "reason": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
