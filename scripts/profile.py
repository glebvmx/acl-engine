# SPDX-License-Identifier: Apache-2.0
"""Offline verification for the dual-stack input, forward and output profile."""
import argparse
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_network
import json
from pathlib import Path
import re
import signal
import subprocess
import sys

from acl_diff import (Exhausted, MAX_BUDGET, SETS, decode_input, interval,
                      read_input, violations_at)
from certificate import AXES, MAX_LEAVES, decision_term, relevant
from prove import cancel_check, checked_evidence, digest

NAMES = ("current", "candidate", *SETS)
DIRECTIONS = ("any", "input", "forward", "output")
PROTOCOLS = {4: {"tcp": 6, "udp": 17, "icmp": 1}, 6: {"tcp": 6, "udp": 17, "icmpv6": 58}}
ADDRESS = {4: IPv4Address, 6: IPv6Address}
MAX_LINKS = 12
MAX_ENTRIES = 256


@dataclass(frozen=True)
class Inventory:
    names: tuple
    zones: tuple
    assignments: tuple

    @classmethod
    def parse(cls, raw):
        if type(raw) is not dict or len(raw) > MAX_LINKS:
            raise ValueError("expected at most 12 named interfaces")
        for name, zone in raw.items():
            if any(type(x) is not str or not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}", x)
                   for x in (name, zone)):
                raise ValueError("invalid interface or zone name")
        names = tuple(sorted(raw))
        zones = tuple(sorted(set(raw.values())))
        return cls(names, zones, tuple(zones.index(raw[x]) + 2 for x in names))

    def label(self, i):
        return ("absent", "other")[i] if i < 2 else "name:" + self.names[i-2]

    def selector(self, expr):
        if expr in ("*", "absent", "other"):
            return {"*": "any_side", "absent": "no_side", "other": "other"}[expr], 0, False
        if type(expr) is not str:
            raise ValueError("invalid interface selector")
        kind, _, value = expr.removeprefix("!").partition(":")
        if kind not in ("name", "zone"):
            raise ValueError("expected a name or zone selector")
        names = self.names if kind == "name" else self.zones
        if value not in names:
            raise ValueError("unknown interface or zone")
        return ("named" if kind == "name" else "in_zone", names.index(value) + 2, expr.startswith("!"))

    def selects(self, selector, i):
        kind, value, negative = selector
        if kind == "any_side":
            return True
        if kind == "no_side":
            return i == 0
        if kind == "other":
            return i == 1
        if not i:
            return False
        actual = self.assignments[i-2] if kind == "in_zone" and i >= 2 else i
        return (actual == value) != negative

    def cells(self):
        for i in range(len(self.names)+2):
            for o in range(len(self.names)+2):
                yield i, o


def direction(i, o):
    if not i:
        return 3 if o else 0
    return 2 if o else 1


@dataclass(frozen=True)
class Entry:
    index: int
    permit: bool
    family: int
    protocol: str
    bounds: tuple
    path: int
    ingress: tuple
    egress: tuple

    def applies(self, inv, i, o):
        return (self.path in (0, direction(i, o)) and
                inv.selects(self.ingress, i) and inv.selects(self.egress, o))


def parse_entry(index, row, inv):
    required = {"src", "dst", "protocol", "action"}
    if type(row) is not dict or not required <= row.keys() or row["action"] not in ("permit", "deny"):
        raise ValueError("invalid rule")
    nets = []
    for key in ("src", "dst"):
        text = row[key]
        if type(text) is not str or "%" in text or not re.fullmatch(r"[a-fA-F0-9.:]+/[0-9]{1,3}", text):
            raise ValueError("expected CIDR")
        nets.append(ip_network(text, strict=False))
    family = nets[0].version
    proto = row["protocol"]
    if family != nets[1].version or type(proto) is not str or proto not in PROTOCOLS[family]:
        raise ValueError("invalid protocol or address family")
    if proto in ("tcp", "udp"):
        required |= {"sport", "dport"}
        if not required <= row.keys():
            raise ValueError("missing port interval")
        ports = (interval(row["sport"]), interval(row["dport"]))
    else:
        ports = ((0, 1), (0, 1))
    path = row.get("direction", "any")
    if set(row) - required - {"direction", "iif", "oif"} or path not in DIRECTIONS:
        raise ValueError("unsupported field or direction")
    bounds = tuple((int(x.network_address), int(x.broadcast_address)+1) for x in nets) + ports
    entry = Entry(index, row["action"] == "permit", family, proto, bounds, DIRECTIONS.index(path),
                  inv.selector(row.get("iif", "*")), inv.selector(row.get("oif", "*")))
    if not any((i or o) and entry.applies(inv, i, o) for i, o in inv.cells()):
        raise ValueError("impossible interface combination")
    return entry


def parse(raw):
    docs = {name: decode_input(data)[1] for name, data in raw.items()}
    op = docs["operator"]
    if type(op) is not dict or set(op) != {"interfaces", *SETS}:
        raise ValueError("expected the full operator document")
    inv = Inventory.parse(op["interfaces"])
    groups = [docs["current"], docs["candidate"], *(op[name] for name in SETS)]
    if any(type(rs) is not list for rs in groups) or sum(map(len, groups)) > MAX_ENTRIES:
        raise ValueError("expected five arrays with at most 256 rules in total")
    return inv, [[parse_entry(n, row, inv) for n, row in enumerate(rs)] for rs in groups]


def witness(inv, i, o, family, proto, point, winners):
    def decision(r):
        return {"action": "permit" if r and r.permit else "deny", "index": r.index if r else None}
    return {"direction": DIRECTIONS[direction(i, o)], "iif": inv.label(i), "oif": inv.label(o),
            "family": family, "src": str(ADDRESS[family](point[0])), "dst": str(ADDRESS[family](point[1])),
            "protocol": proto, "sport": point[2], "dport": point[3],
            "previous": decision(winners[0]), "candidate": decision(winners[1])}


def partition(inv, groups, budget):
    """Propose a total table, or one witness. AnTT rechecks both against unsliced lists."""
    if type(budget) is not int or not 1 <= budget <= MAX_BUDGET:
        raise ValueError("invalid budget")
    leaves = 0
    cost = len(groups) + sum(map(len, groups))
    violations = {}

    def visit(active, bounds):
        nonlocal budget, leaves
        if violations:
            return ""
        budget -= len(active) + sum(map(len, active))
        if budget < 0:
            raise Exhausted("profile budget exhausted")
        live = [list(relevant(rs, bounds)) for rs in active]
        options = []
        for axis, (lo, end) in enumerate(bounds):
            cuts = sorted({v for rs in live for r in rs for v in r.bounds[axis] if lo < v < end})
            if cuts:
                options.append((len(cuts), axis, cuts[len(cuts)//2]))
        if options:
            _, axis, pivot = min(options)
            lo, end = bounds[axis]

            def child(x, y):
                remaining = [[r for r in rs if r.bounds[axis][0] < y and x < r.bounds[axis][1]]
                             for rs in live]
                return visit(remaining, bounds[:axis]+[(x, y)]+bounds[axis+1:])

            return f"(cut {AXES[axis]} {pivot-1} {child(lo, pivot)} {child(pivot, end)})"
        leaves += 1
        budget -= cost
        if leaves > MAX_LEAVES or budget < 0:
            raise Exhausted("profile leaf or work limit")
        winners = [rs[0] if rs else None for rs in live]
        for violation in violations_at(winners):
            violations[violation] = witness(inv, i, o, family, proto, [a for a, _ in bounds], winners)
        return "leaf"

    table = {}
    for i, o in inv.cells():
        if not (i or o):
            continue
        for family, protocols in PROTOCOLS.items():
            end = 2**(32 if family == 4 else 128)
            for proto in protocols:
                budget -= cost
                limit = 65536 if proto in ("tcp", "udp") else 1
                active = [[r for r in rs if r.family == family and r.protocol == proto and
                           r.applies(inv, i, o)] for rs in groups]
                tree = visit(active, [(0, end)]*2 + [(0, limit)]*2)
                if violations:
                    return violations, {}
                table[i, o, family, proto] = tree
    return {}, table


def lookup(inv, rules, i, o, family, proto, point):
    return next((r for r in rules if r.family == family and r.protocol == proto and r.applies(inv, i, o)
                 and all(a <= x < b for x, (a, b) in zip(point, r.bounds))), None)


def replay(inv, groups, violations):
    """Re-evaluate the reported header on the original lists, including all misses."""
    if type(violations) is not dict or not violations:
        raise ValueError("missing witness")
    w = next(iter(violations.values()))
    if type(w) is not dict or not {"iif", "oif", "family", "protocol", "src", "dst", "sport", "dport"} <= w.keys():
        raise ValueError("incomplete witness")
    labels = [inv.label(i) for i in range(len(inv.names)+2)]
    i, o = labels.index(w["iif"]), labels.index(w["oif"])
    f, proto = w["family"], w["protocol"]
    if not (i or o) or type(f) is not int or f not in ADDRESS or type(proto) is not str or proto not in PROTOCOLS[f]:
        raise ValueError("invalid witness context")
    limit = 65536 if proto in ("tcp", "udp") else 1
    if any(type(w[k]) is not int or not 0 <= w[k] < limit for k in ("sport", "dport")):
        raise ValueError("invalid witness ports")
    if any(type(w[k]) is not str or "%" in w[k] for k in ("src", "dst")):
        raise ValueError("invalid witness address")
    point = [int(ADDRESS[f](w["src"])), int(ADDRESS[f](w["dst"])), w["sport"], w["dport"]]
    winners = [lookup(inv, rs, i, o, f, proto, point) for rs in groups]
    actual = witness(inv, i, o, f, proto, point, winners)
    confirmed = {v: actual for v in violations_at(winners)}
    if json.dumps(violations, sort_keys=True) != json.dumps(confirmed, sort_keys=True):
        raise ValueError("witness does not replay")
    return i, o, f, proto, point, confirmed


def selector_term(selector):
    kind, number, neg = selector
    return kind if not number else f"{kind} {number} {str(neg).lower()}"


def entry_term(r):
    (s, se), (d, de), (sl, sh), (dl, dh) = r.bounds
    width = 32 if r.family == 4 else 128
    sp, dp = width+1-(se-s).bit_length(), width+1-(de-d).bit_length()
    if r.protocol in ("icmp", "icmpv6"):
        sh = dh = 65536
    return (f"record {{ guard = record {{ path = {r.path}; ingress = {selector_term(r.ingress)}; "
            f"egress = {selector_term(r.egress)} }}; predicate = record {{ family = {r.family}; "
            f"rule = record {{ src = {s}; src_prefix = {sp}; dst = {d}; dst_prefix = {dp}; "
            f"protocol = {PROTOCOLS[r.family][r.protocol]}; sport_lo = {sl}; sport_hi = {sh-1}; "
            f"dport_lo = {dl}; dport_hi = {dh-1}; permit = {str(r.permit).lower()} }} }} }}")


IMPORTS = """-- SPDX-License-Identifier: Apache-2.0
from Prim.Native.String use String
from Rattle.check_acl.crate.proofs.Profile use
  Policy, valid, audit, Row, Cell, Through, begin, extend, cell, certify, refute, Preserved
from Rattle.check_acl.crate.proofs.Network use Header
from Rattle.check_acl.crate.proofs.Interfaces use Context, pair, any_side, no_side, other, named, in_zone
from Rattle.check_acl.crate.proofs.Coverage use cut, leaf, source, destination, source_port, destination_port
from std.Path use refl, ◌≡◌
from std.Bool use true, false
from std.List use List, [], ◌∷◌
from std.Option use none, some
"""


def policy_term(inv, groups, name):
    # Names pass the closed ASCII grammar in Inventory.parse. Preserve the
    # dictionaries too, so renaming a zone cannot reuse the numeric binding.
    names = " ∷ ".join([*(json.dumps(n) for n in inv.names), "[]"])
    zones = " ∷ ".join([*(json.dumps(n) for n in inv.zones), "[]"])
    labels = (f"abbrev pub {name}_links : List String\n{name}_links = {names}\n"
              f"abbrev pub {name}_zones : List String\n{name}_zones = {zones}\n")
    fields = ["zones = " + " ∷ ".join([*map(str, inv.assignments), "[]"])]
    for key, rules in zip(NAMES, groups):
        fields.append(key+" = "+" ∷\n    ".join([*(entry_term(r) for r in rules), "[]"]))
    return labels + f"abbrev pub {name} : Policy\n{name} = record {{\n  " + ";\n  ".join(fields) + "\n}\n"


def through(p, terms):
    proof = f"(begin ({p}) {terms[0]})"
    for n, term in enumerate(terms[1:]):
        proof = f"(extend ({p}) {n} {proof} {term})"
    return proof


def certify_table(inv, table, *, policy="policy", prefix=""):
    def forest(i, o, f):
        tcp, udp, icmp = ["leaf" if not (i or o) else table[i, o, f, t] for t in PROTOCOLS[f]]
        return f"(record {{ tcp = {tcp}; udp = {udp}; icmp = {icmp} }})"

    indices = range(len(inv.names)+2)
    lines = []
    for i in indices:
        cells = []
        for o in indices:
            key = f"{prefix}at_{i}_{o}"
            cells.append(key)
            lines.extend([f"{key} : Cell {policy} {i} {o}",
                          f"{key} = cell {policy} {i} {o} {forest(i,o,4)} {forest(i,o,6)} refl refl"])
        lines.extend([f"{prefix}row_{i} : Row {policy} {i}", f"{prefix}row_{i} = {through(f'Cell {policy} {i}', cells)}"])
    proof = through(f"Row {policy}", [f"{prefix}row_{i}" for i in indices])
    lines.extend([f"pub {prefix}safe : Preserved {policy}", f"{prefix}safe = (certify {policy} refl {proof}).1"])
    return "\n".join(lines)+"\n"


def refutation(inv, groups, violations, *, policy="policy"):
    i, o, f, proto, (s, d, sp, dp), checks = replay(inv, groups, violations)
    point = (f"record {{ family = {f}; fragment = false; packet = record {{ src = {s}; dst = {d}; "
             f"protocol = {PROTOCOLS[f][proto]}; sport = {sp}; dport = {dp} }} }}")
    audit = f"(audit {policy} context witness.family witness.packet)"
    lines = ["abbrev pub witness : Header", f"witness = {point}",
             "abbrev pub context : Context", f"context = pair {i} {o}"]
    for name in checks:
        lines.extend([f"pub {name}_found : {audit}.{name} ≡ true", f"{name}_found = refl"])
    for side in ("previous", "candidate"):
        result = decision_term(next(iter(checks.values()))[side])
        lines.extend([f"pub {side}_decision : {audit}.{side} ≡ {result}", f"{side}_decision = refl"])
    lines.extend([f"pub unsafe : Preserved {policy} → ⊥",
                  f"unsafe = refute {policy} witness context refl refl refl"])
    return "\n".join(lines)+"\n"


def claim(raw, budget, reported=None):
    inv, groups = parse(raw)
    if reported is None:
        violations, table = partition(inv, groups, budget)
    else:
        if budget < len(groups) + sum(map(len, groups)):
            raise Exhausted("replay budget exhausted")
        if (type(reported) is not dict or reported.get("schema") != "dual-stack/v1" or
                reported.get("status") != "FAIL" or
                reported.get("input_sha256") != {k: digest(v) for k, v in raw.items()}):
            raise ValueError("expected a FAIL report for these exact inputs")
        violations = reported.get("violations")
        replay(inv, groups, violations)
    term = IMPORTS + policy_term(inv, groups, "policy")
    term += "pub well_formed : valid policy ≡ true\nwell_formed = refl\n"
    term += refutation(inv, groups, violations) if violations else certify_table(inv, table)
    return violations, term


def witness_binding(inv, groups, violations, policy):
    i, o, f, proto, (s, d, sp, dp), checks = replay(inv, groups, violations)
    link = (f"pub selected : context ≡ pair {i} {o}\nselected = refl\n"
             f"pub point : witness ≡ record {{ family = {f}; fragment = false; packet = "
             f"record {{ src = {s}; dst = {d}; protocol = {PROTOCOLS[f][proto]}; "
             f"sport = {sp}; dport = {dp} }} }}\npoint = refl\n")
    audit = f"(audit {policy} context witness.family witness.packet)"
    for kind in checks:
        link += f"pub {kind}_bound : {audit}.{kind} ≡ true\n{kind}_bound = refl\n"
    for side in ("previous", "candidate"):
        result = decision_term(next(iter(checks.values()))[side])
        link += f"pub {side}_bound : {audit}.{side} ≡ {result}\n{side}_bound = refl\n"
    return link


def binding(raw, violations):
    inv, groups = parse(raw)
    name = "unsafe, context, witness" if violations else "safe"
    link = IMPORTS + ("from Rattle.check_acl.crate.proofs.Certificate use "
                      f"policy, policy_links, policy_zones, {name}\n")
    link += policy_term(inv, groups, "submitted")
    link += "pub bound : submitted ≡ policy\nbound = refl\n"
    link += "pub links : submitted_links ≡ policy_links\nlinks = refl\n"
    link += "pub zones : submitted_zones ≡ policy_zones\nzones = refl\n"
    if violations:
        link += witness_binding(inv, groups, violations, "submitted")
        link += "pub rejected : Preserved submitted → ⊥\nrejected = unsafe\n"
    else:
        link += "pub accepted : Preserved submitted\naccepted = safe\n"
    return link


def verify(raw, budget=1_000_000, reported=None):
    if type(budget) is not int or not 1 <= budget <= MAX_BUDGET:
        raise ValueError("invalid budget")
    violations, term = claim(raw, budget, reported)
    link = binding(raw, violations)
    evidence = checked_evidence(term, link, raw, profile=True)
    return {"schema": "dual-stack/v1", "status": "FAIL" if violations else "PASS",
            "violations": violations, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator", required=True, type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        raw = {key: read_input(getattr(args, key))[0] for key in ("current", "candidate", "operator")}
        prior = read_input(args.replay)[1] if args.replay else None
        if args.replay and prior is None:
            raise ValueError("empty replay")
        result = verify(raw, args.budget, prior)
    except (Exhausted, OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        result = {"status": "UNKNOWN", "reason": str(error)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
