# SPDX-License-Identifier: Apache-2.0
"""Certify the outcome for every possible route of a declared ingress packet."""
import argparse
from dataclasses import dataclass
from ipaddress import ip_network
import json
from pathlib import Path
import signal
import subprocess
import sys

from acl_diff import decode_input, Exhausted, read_input, violations_at
from execution import items, packet
import profile
from prove import cancel_check, checked_evidence, digest


@dataclass(frozen=True)
class Route:
    network: object
    metric: int
    outputs: tuple
    index: int


def routes(inv, doc):
    if (type(doc) is not dict or set(doc) != {"complete", "generation", "links", "routes"}
            or doc["complete"] is not True or type(doc["generation"]) is not int or doc["generation"] < 1):
        raise ValueError("incomplete route snapshot")
    links, rows = doc["links"], doc["routes"]
    if type(links) is not dict or set(links) != set(inv.names):
        raise ValueError("missing link evidence")
    for link in links.values():
        if (type(link) is not dict or set(link) != {"kind", "up"} or type(link["up"]) is not bool
                or link["kind"] not in ("lan", "wan", "tunnel")):
            raise ValueError("unknown link type or state")
    if type(rows) is not list or len(rows) > 128:
        raise ValueError("expected at most 128 routes")
    result, ranks = [], set()
    for n, r in enumerate(rows):
        if (type(r) is not dict or set(r) != {"prefix", "metric", "via"} or type(r["prefix"]) is not str
                or "%" in r["prefix"] or "/" not in r["prefix"]
                or type(r["metric"]) is not int or not 0 <= r["metric"] < 2**32):
            raise ValueError("unsupported route")
        net, metric, via = ip_network(r["prefix"]), r["metric"], r["via"]
        if (net, metric) in ranks:
            raise ValueError("unresolved equal-rank routes")
        ranks.add((net, metric))
        if via == "local":
            if net.num_addresses != 1 or metric != 0:
                raise ValueError("local routes must have host scope and zero metric")
            outputs = (0,)
        else:
            if (type(via) is not list or not via or any(type(v) is not str or v not in links for v in via)
                    or len(set(via)) != len(via)):
                raise ValueError("invalid next-hop set")
            outputs = tuple(inv.names.index(v)+2 for v in via if links[v]["up"])
        result.append(Route(net, metric, outputs, n))
    return sorted(result, key=lambda r: (-r.network.prefixlen, r.metric))


def parse(raw):
    inv, groups = profile.parse({k: raw[k] for k in ("current", "candidate", "operator")})
    doc = decode_input(raw["routes"])[1]
    table = routes(inv, doc)
    query = decode_input(raw["query"])[1]
    if (type(query) is not dict or set(query) != {"route_sha256", "generation", "packet"}
            or type(query["generation"]) is not int or query["generation"] != doc["generation"]
            or query["route_sha256"] != digest(raw["routes"])):
        raise ValueError("stale route evidence")
    q = query["packet"]
    if type(q) is not dict or "oif" in q or "expected" in q:
        raise ValueError("expected an ingress header without an output decision")
    flow = packet(inv, dict(q, oif="absent", expected="accept"))
    if flow.i < 2 or not doc["links"][inv.names[flow.i-2]]["up"]:
        raise ValueError("ingress must be a known active link")
    return inv, groups, table, flow


def resolve(table, flow):
    dest = profile.ADDRESS[flow.family](flow.point[1])
    failures = []
    for r in table:
        if dest in r.network:
            if r.outputs:
                return r, failures
            failures.append(r.index)
    raise ValueError("no usable route")


def audit(inv, groups, flow, route):
    for o in route.outputs:
        winners = [profile.lookup(inv, rs, flow.i, o, flow.family, flow.proto, flow.point) for rs in groups]
        bad = {k: profile.witness(inv, flow.i, o, flow.family, flow.proto, flow.point, winners)
               for k in violations_at(winners)}
        if bad:
            return o, bad
    return None, {}


IMPORTS = profile.IMPORTS + """from Rattle.check_acl.crate.proofs.Routing use
  Ingress, Route, ranked, lookup, Preserves, certify_path, reject_path
"""


def model(raw, name):
    inv, groups, table, flow = parse(raw)
    lines = [profile.policy_term(inv, groups, name),
             f"pub valid_{name} : valid {name} ≡ true\nvalid_{name} = refl"]
    rows = [f"record {{ family = {r.network.version}; network = {int(r.network.network_address)}; "
            f"length = {r.network.prefixlen}; metric = {r.metric}; outputs = {items(r.outputs)} }}" for r in table]
    s, d, sp, dp = flow.point
    h = (f"record {{ input = {flow.i}; header = record {{ family = {flow.family}; fragment = false; "
         f"packet = record {{ src = {s}; dst = {d}; protocol = {profile.PROTOCOLS[flow.family][flow.proto]}; "
         f"sport = {sp}; dport = {dp} }} }} }}")
    lines.append(f"abbrev pub {name}_table : List Route\n{name}_table = {items(rows)}")
    lines.append(f"abbrev pub {name}_flow : Ingress\n{name}_flow = {h}")
    hashes = items(json.dumps(digest(raw[k])) for k in sorted(raw))
    lines.append(f"abbrev pub {name}_hashes : List String\n{name}_hashes = {hashes}")
    return "\n".join(lines)+"\n"


def proofs(raw, outputs, bad):
    term = IMPORTS + model(raw, "policy")
    term += (f"pub selected_path : lookup policy_flow policy_table ≡ {items(outputs)}\nselected_path = refl\n"
             "pub order : ranked policy_flow policy_table ≡ true\norder = refl\n")
    if bad:
        inv, groups, table, flow = parse(raw)
        o, actual = audit(inv, groups, flow, resolve(table, flow)[0])
        if bad != actual:
            raise ValueError("invalid route witness")
        term += profile.refutation(inv, groups, bad)
        term += (f"pub sides : context ≡ pair policy_flow.input {o}\nsides = refl\n"
                 "pub point : witness ≡ policy_flow.header\npoint = refl\n"
                 "pub denied : Preserves policy policy_flow policy_table → ⊥\n"
                 "denied = reject_path policy policy_flow policy_table refl\n")
        claim = "denied, witness, context"
    else:
        term += ("pub approved : Preserves policy policy_flow policy_table\n"
                 "approved = certify_path policy policy_flow policy_table refl order refl\n")
        claim = "approved"
    link = IMPORTS + ("from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, "
                      f"policy_table, policy_flow, policy_hashes, {claim}\n")
    link += model(raw, "submitted")
    for suffix in ("", "_links", "_zones", "_table", "_flow", "_hashes"):
        link += f"pub bound{suffix} : submitted{suffix} ≡ policy{suffix}\nbound{suffix} = refl\n"
    if bad:
        link += profile.witness_binding(inv, groups, bad, "submitted")
        link += "pub refused : Preserves submitted submitted_flow submitted_table → ⊥\nrefused = denied\n"
    else:
        link += "pub accepted : Preserves submitted submitted_flow submitted_table\naccepted = approved\n"
    return term, link


def verify(raw):
    inv, groups, table, flow = parse(raw)
    route, skipped = resolve(table, flow)
    o, bad = audit(inv, groups, flow, route)
    term, link = proofs(raw, route.outputs, bad)
    evidence = checked_evidence(term, link, raw, profile="routing")
    doc = decode_input(raw["routes"])[1]
    return {"schema": "routing/v1", "status": "FAIL" if bad else "PASS", "violations": bad,
            "generation": doc["generation"], "skipped_down": skipped, "route_index": route.index,
            "prefix": str(route.network), "metric": route.metric, "ingress": inv.label(flow.i),
            "paths": [{"oif": inv.label(v), "kind": doc["links"][inv.names[v-2]]["kind"] if v else "local"}
                      for v in route.outputs],
            "violating_output": inv.label(o) if o is not None else None, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    for key in ("operator", "routes", "query"):
        parser.add_argument("--"+key, required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify({k: read_input(getattr(args, k))[0]
                         for k in ("current", "candidate", "operator", "routes", "query")})
    except (ValueError, Exhausted, OSError, RecursionError, subprocess.TimeoutExpired) as exc:
        result = {"status": "UNKNOWN", "reason": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
