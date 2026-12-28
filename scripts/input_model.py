# SPDX-License-Identifier: Apache-2.0
"""Project the original JSON values into AnTT without using the ACL normalizer."""
from ipaddress import IPv4Address
import json
import re

OPERATOR = ("exceptions", "management", "forbidden")
TEXT = ("action", "protocol", "src", "dst")
PORTS = ("sport", "dport")
FAILURES = ("unauthorized", "missing_management", "isolation_violation")


def fields(pairs):
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("duplicate key in submitted JSON")
    return obj


def literal(value):
    # No quotes, escapes, comments or source-language syntax can enter a literal.
    if type(value) is not str or not re.fullmatch(r"[a-z0-9./]{1,18}", value):
        raise ValueError("unsupported text in submitted rule")
    return f'"{value}"'


def interval(value):
    if (type(value) is not list or len(value) != 2
            or any(type(n) is not int or not 0 <= n <= 65535 for n in value)):
        raise ValueError("invalid submitted interval")
    return f"some ({value[0]}, {value[1]})"


def row_term(row):
    if type(row) is not dict or set(row) not in (set(TEXT), set(TEXT + PORTS)):
        raise ValueError("invalid submitted rule fields")
    terms = [f"{key} = {literal(row[key])}" for key in TEXT]
    for key in PORTS:
        terms.append(f"{key} = " + (interval(row[key]) if key in row else "none"))
    return "record { " + "; ".join(terms) + " }"


def list_term(rows):
    if type(rows) is not list:
        raise ValueError("expected ordered ACL array")
    return " ∷\n    ".join([row_term(row) for row in rows] + ["[]"])


def witness_equalities(name, packet):
    """Bind the diagnostic fields independently of the certificate generator."""
    if type(packet) is not dict or set(packet) != {
            "src", "dst", "protocol", "sport", "dport", "previous", "candidate"}:
        raise ValueError("invalid witness")
    protocols = {"tcp": 6, "udp": 17, "icmp": 1}
    proto = packet["protocol"]
    if type(proto) is not str or proto not in protocols:
        raise ValueError("invalid witness protocol")
    if any(type(packet[k]) is not str for k in ("src", "dst")):
        raise ValueError("invalid witness address")
    src, dst = (int(IPv4Address(packet[k])) for k in ("src", "dst"))
    sport, dport = packet["sport"], packet["dport"]
    if not all(type(p) is int and 0 <= p <= 65535 for p in (sport, dport)):
        raise ValueError("invalid witness port")
    point = f"{name}_packet"
    audit = f"(report policies {point})"
    lines = [
        f"pub submitted_{point} : {point} ≡ record {{ src = {src}; dst = {dst}; "
        f"protocol = {protocols[proto]}; sport = {sport}; dport = {dport} }}",
        f"submitted_{point} = refl",
        f"pub submitted_{name}_found : {audit}.{name} ≡ true",
        f"submitted_{name}_found = refl",
    ]
    for side in ("previous", "candidate"):
        d = packet[side]
        if type(d) is not dict or set(d) != {"action", "index"} or d["action"] not in ("permit", "deny"):
            raise ValueError("invalid witness decision")
        i = d["index"]
        if i is not None and (type(i) is not int or not 0 <= i < 1024):
            raise ValueError("invalid witness index")
        index = "none" if i is None else f"some {i}"
        permit = "true" if d["action"] == "permit" else "false"
        lines.extend([f"pub submitted_{name}_{side} : {audit}.{side} ≡ "
                      f"record {{ valid = true; permit = {permit}; index = {index} }}",
                      f"submitted_{name}_{side} = refl"])
    return lines


def binding(raw, report, module="Certificate", *, equivalent=False):
    """Require the claim and a proof of equality to an independent decoding."""
    if module not in ("Certificate", "Counterexample"):
        raise ValueError("unexpected proof module")
    # Re-read the same immutable snapshots, never the analyzer's parsed objects.
    docs = {name: json.loads(data.decode("utf-8"), object_pairs_hook=fields)
            for name, data in raw.items()}
    if equivalent:
        if set(docs) != {"current", "candidate"}:
            raise ValueError("unexpected inputs for equivalence")
        guard = {"exceptions": [], "management": docs["current"], "forbidden": []}
    else:
        guard = docs["operator"]
    if type(guard) is not dict or set(guard) != set(OPERATOR):
        raise ValueError("invalid operator document")
    if type(report) is not dict or set(report) != {"status", "violations"} or type(report["violations"]) is not dict:
        raise ValueError("invalid certificate report")
    if report["status"] == "PASS" and not report["violations"]:
        claims = ["safe"]
    elif report["status"] == "FAIL" and report["violations"] and set(report["violations"]) <= set(FAILURES):
        claims = [f"{name}_refutes" for name in FAILURES if name in report["violations"]]
    else:
        raise ValueError("inconsistent claim")
    lines = [
        "-- SPDX-License-Identifier: Apache-2.0",
        "-- Generated from the original JSON values by scripts/input_model.py.",
        "from Rattle.check_acl.crate.proofs.Input use Documents, ReadAs, normalized",
        "from Rattle.check_acl.crate.proofs.Coverage use Preserved",
    ]
    if equivalent:
        lines.append("from Rattle.check_acl.crate.proofs.PacketSets use Equivalent, same_access, both_ways")
    witnesses = [name for name in FAILURES if name in report["violations"]]
    imports = claims + [f"{name}_packet" for name in witnesses]
    if witnesses:
        lines.extend(["from Rattle.check_acl.crate.proofs.Coverage use report",
                      "from std.Bool use true, false", "from std.Path use ◌≡◌"])
    lines.extend([
        f"from Rattle.check_acl.crate.proofs.{module} use policies, " + ", ".join(imports),
        "from std.List use [], ◌∷◌",
        "from std.Option use none, some",
        "from std.Path use refl, subst, sym",
        "",
        "abbrev pub submitted : Documents",
        "submitted = record {",
        f'  current = {list_term(docs["current"])};',
        f'  candidate = {list_term(docs["candidate"])};',
    ])
    lines.extend(f"  {name} = {list_term(guard[name])};" for name in OPERATOR)
    lines.extend(["}", "", "pub bound : ReadAs submitted policies", "bound = (refl, refl)"])
    for name in witnesses:
        lines.extend(["", *witness_equalities(name, report["violations"][name])])
    for claim in claims:
        if claim == "safe":
            lines.extend(["", "pub submitted_safe : Preserved (normalized submitted)",
                          "submitted_safe = subst Preserved (sym bound.1) safe"])
        else:
            lines.extend(["", f"pub submitted_{claim} : Preserved (normalized submitted) → ⊥",
                          f"submitted_{claim} ok = {claim} (subst Preserved bound.1 ok)"])
    if equivalent:
        pair = "(normalized submitted).current (normalized submitted).candidate"
        if claims == ["safe"]:
            lines.extend(["", f"pub same : Equivalent {pair}",
                          f"same = same_access {pair} submitted_safe"])
        else:
            lines.extend(["", f"pub different : Equivalent {pair} → ⊥",
                          f"different eq = submitted_{claims[0]} (both_ways {pair} eq)"])
    return "\n".join(lines) + "\n"
