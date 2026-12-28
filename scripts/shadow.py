# SPDX-License-Identifier: Apache-2.0
"""Check first-match shadowing of one zero-based rule without editing the ACL."""
import argparse
from ipaddress import IPv4Address
import json
import signal
from pathlib import Path
import subprocess
import sys

from acl_diff import Exhausted, MAX_BUDGET, parse_acl, read_input
from certificate import NUM, certificate, rule_term
from input_model import fields, list_term
from prove import cancel_check, checked_evidence


def overlap(prefix, target):
    for rule in prefix:
        if rule.protocol != target.protocol:
            continue
        point = [max(x, y) for (x, _), (y, _) in zip(rule.bounds, target.bounds)]
        if all(v < min(x, y) for v, (_, x), (_, y) in zip(point, rule.bounds, target.bounds)):
            return {"src": str(IPv4Address(point[0])), "dst": str(IPv4Address(point[1])),
                    "sport": point[2], "dport": point[3], "protocol": rule.protocol}
    return None


def packet_term(packet):
    return (f"record {{ src = {int(IPv4Address(packet['src']))}; dst = {int(IPv4Address(packet['dst']))}; "
            f"protocol = {NUM[packet['protocol']]}; sport = {packet['sport']}; dport = {packet['dport']} }}")


def shadow_binding(raw, rules, index, status, witnesses):
    def acl(rs):
        return " ∷\n    ".join([rule_term(r) for r in rs] + ["[]"])

    # Require the selected position and the full original ACL, including its suffix.
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=fields)
    claim = "safe" if status != "PARTIAL" else "unauthorized_packet"
    result = f"""-- SPDX-License-Identifier: Apache-2.0
from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs
from Rattle.check_acl.crate.proofs.Shadow use
  Focus, original, without, count, Full, Partial, Clear, full_check, clear_check, removal
from Rattle.check_acl.crate.proofs.PacketSets use Equivalent
from Rattle.check_acl.crate.proofs.Certificate use {claim}
from Rattle.rattle_net_acl.specs use Packet, policy_ok
from std.Bool use true, false
from std.List use [], ◌∷◌
from std.Option use none, some
from std.Path use refl, ◌≡◌

abbrev pub submitted : Documents
submitted = record {{
  current = {list_term(rows)};
  candidate = []; exceptions = []; management = []; forbidden = [];
}}

abbrev pub selected : Focus
selected = record {{
  prefix = {acl(rules[:index])};
  target = {rule_term(rules[index])};
  suffix = {acl(rules[index+1:])};
}}

pub bound : ReadAs submitted (record {{
  current = original selected; candidate = []; exceptions = []; management = []; forbidden = [];
}})
bound = (refl, refl)

pub position : count selected.prefix ≡ {index}
position = refl

pub valid : policy_ok (original selected) ≡ true
valid = refl

"""
    if status == "FULL":
        return result + """pub shadowed : Full selected
shadowed = full_check selected safe

pub removable : Equivalent (original selected) (without selected)
removable = removal selected valid shadowed
"""
    if status == "NONE":
        return result + """pub visible : Clear selected
visible = clear_check selected safe
"""
    return result + f"""abbrev pub blocked : Packet
blocked = {packet_term(witnesses["blocked"])}

pub live : unauthorized_packet ≡ {packet_term(witnesses["live"])}
live = refl

pub mixed : Partial selected blocked unauthorized_packet
mixed = ((omega, omega, omega, omega, refl), refl, refl,
         (omega, omega, omega, omega, refl), refl, refl, refl)
"""


def check_rule(path, index, budget):
    raw, rows = read_input(path)
    rules = parse_acl(rows, "acl")
    if type(index) is not int or not 0 <= index < len(rules):
        raise ValueError("index outside ACL")
    if type(budget) is not int or not 1 <= budget <= MAX_BUDGET:
        raise ValueError(f"budget must be in 1..{MAX_BUDGET}")
    budget -= len(rules) + index
    if budget < 1:
        raise Exhausted("budget exhausted")
    blocked = overlap(rules[:index], rules[index])
    # Membership in a match region ignores whether a rule permits or denies.
    prefix = [dict(row, action="permit") for row in rows[:index]]
    target = [dict(rows[index], action="permit")]
    guard = {"exceptions": [], "management": [], "forbidden": [] if blocked else prefix}
    report, term = certificate(prefix if blocked else target, target, guard, budget)
    witnesses = {}
    if report["status"] == "PASS":
        status = "FULL" if blocked else "NONE"
    elif blocked and set(report["violations"]) == {"unauthorized"}:
        exposed = report["violations"]["unauthorized"]
        witnesses = {"blocked": blocked, "live": {k: exposed[k] for k in blocked}}
        status = "PARTIAL"
    else:
        raise ValueError("inconsistent shadowing certificate")
    link = shadow_binding(raw, rules, index, status, witnesses)
    evidence = checked_evidence(term, link, {"acl": raw}, shadow=True)
    return {"status": status, "index": index, "witnesses": witnesses, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("acl", type=Path)
    parser.add_argument("index", type=int)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        result = check_rule(args.acl, args.index, args.budget)
    except (Exhausted, OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        result = {"status": "UNKNOWN", "reason": str(error)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if result["status"] == "UNKNOWN" else 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
