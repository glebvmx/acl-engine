# SPDX-License-Identifier: Apache-2.0
"""Check one stateless nftables execution trace. This command never authorizes a commit."""
import argparse
import json
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
import re
import signal
import subprocess
import sys

from acl_diff import Exhausted, decode_input, read_input
from profile import Inventory, PROTOCOLS, direction, entry_term, lookup, parse_entry
from prove import cancel_check, checked_evidence, digest

HOOKS = ("prerouting", "input", "forward", "output", "postrouting")
PATHS = {1: ("prerouting", "input"), 2: ("prerouting", "forward", "postrouting"),
         3: ("output", "postrouting")}
FAMILIES = {"ip": 4, "ip6": 6, "inet": 0}
VERDICTS = ("accept", "drop")
MAX_CHAINS = 32
MAX_RULES = 128
MAX_EXPANSION = 1024


@dataclass(frozen=True)
class Flow:
    i: int
    o: int
    family: int
    proto: str
    point: tuple
    expected: str

    def sides(self, hook):
        return (0 if hook == "postrouting" else self.i, 0 if hook == "prerouting" else self.o)


def packet(inv, data):
    keys = {"iif", "oif", "src", "dst", "protocol", "sport", "dport", "expected"}
    if type(data) is not dict or set(data) != keys or data["expected"] not in VERDICTS:
        raise ValueError("expected a packet and an operator verdict")
    labels = [inv.label(n) for n in range(len(inv.names)+2)]
    i, o = labels.index(data["iif"]), labels.index(data["oif"])
    if not (i or o) or any(type(data[k]) is not str or "%" in data[k] for k in ("src", "dst")):
        raise ValueError("invalid packet context")
    src, dst = ip_address(data["src"]), ip_address(data["dst"])
    proto = data["protocol"]
    if dst.version != src.version or type(proto) is not str or proto not in PROTOCOLS[src.version]:
        raise ValueError("invalid packet family or protocol")
    ports = data["sport"], data["dport"]
    limit = 65536 if proto in ("tcp", "udp") else 1
    if any(type(p) is not int or not 0 <= p < limit for p in ports):
        raise ValueError("invalid packet ports")
    return Flow(i, o, src.version, proto, (int(src), int(dst), *ports), data["expected"])


@dataclass(frozen=True)
class Rule:
    op: str
    guard: object
    target: object


def parse_rule(inv, family, rule):
    if type(rule) is not dict or "op" not in rule:
        raise ValueError("expected rule")
    op = rule["op"]
    keys = {"op"}
    if op in ("jump", "goto"):
        keys.add("target")
        if type(rule.get("target")) is not str:
            raise ValueError("expected a chain target")
    elif op not in (*VERDICTS, "return", "continue"):
        raise ValueError("unsupported verdict")
    guard = None
    if "match" in rule:
        keys.add("match")
        m = rule["match"]
        if type(m) is not dict or "action" in m or "direction" in m:
            raise ValueError("match must use hook-visible fields")
        guard = parse_entry(0, dict(m, action="permit"), inv)
        if family and family != guard.family:
            raise ValueError("match outside table family")
    if set(rule) != keys:
        raise ValueError("unsupported expression")
    return Rule(op, guard, rule.get("target"))


class Program:
    def __init__(self, data):
        if type(data) is not dict or set(data) != {"interfaces", "chains"}:
            raise ValueError("expected interfaces and chains")
        self.inv = Inventory.parse(data["interfaces"])
        chains = data["chains"]
        if type(chains) is not list or len(chains) > MAX_CHAINS:
            raise ValueError("expected at most 32 chains")
        self.rules, self.bases, self.families = {}, {}, {}
        count = 0
        for c in chains:
            common = {"family", "name", "rules"}
            if type(c) is not dict or not common <= c.keys():
                raise ValueError("incomplete chain")
            name = c["name"]
            if (type(name) is not str or not re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,30}", name)
                    or name in self.rules or type(c["family"]) is not str or c["family"] not in FAMILIES):
                raise ValueError("invalid chain name or family")
            family = self.families[name] = FAMILIES[c["family"]]
            if set(c) != common:
                if (set(c) != common | {"hook", "priority", "policy"} or c["hook"] not in HOOKS
                        or type(c["priority"]) is not int or not -(2**31) <= c["priority"] < 2**31
                        or c["policy"] not in VERDICTS):
                    raise ValueError("invalid base chain")
                for base, old in self.bases.items():
                    prev = self.families[base]
                    if ((not prev or not family or prev == family) and c["hook"] == old["hook"]
                            and c["priority"] == old["priority"]):
                        raise ValueError("ambiguous order at hook")
                self.bases[name] = c
            if type(c["rules"]) is not list or count + len(c["rules"]) > MAX_RULES:
                raise ValueError("expected at most 128 rules in total")
            count += len(c["rules"])
            self.rules[name] = [parse_rule(self.inv, family, r) for r in c["rules"]]
        self.order = sorted(self.bases, key=lambda n: (HOOKS.index(self.bases[n]["hook"]),
                                                      self.bases[n]["priority"], n))
        self.validate_calls()

    def validate_calls(self):
        sizes = {}

        def size(name, visiting):
            if name in visiting:
                raise ValueError("recursive jump or goto")
            if name in sizes:
                return sizes[name]
            result = 1
            for r in self.rules[name]:
                result += 1
                if r.target is not None:
                    if (r.target not in self.rules or r.target in self.bases
                            or self.families[r.target] != self.families[name]):
                        raise ValueError("unresolved or invalid call")
                    result += size(r.target, visiting | {name})
            sizes[name] = result
            return result

        for name in self.rules:
            size(name, set())
        if sum(sizes[n] for n in self.order) > MAX_EXPANSION:
            raise Exhausted("chain expansion limit")

    def evaluate(self, flow):
        trace = []

        def visit(name):
            for n, rule in enumerate(self.rules[name]):
                if rule.guard and not lookup(self.inv, [rule.guard], *flow.sides(hook),
                                             flow.family, flow.proto, flow.point):
                    continue
                trace.append((base, name, n))
                if rule.op == "continue":
                    continue
                if rule.op == "return":
                    return None
                if rule.op in VERDICTS:
                    return rule.op
                verdict = visit(rule.target)
                if verdict or rule.op == "goto":
                    return verdict
            return None

        path = PATHS[direction(flow.i, flow.o)]
        for base in self.order:
            c = self.bases[base]
            hook = c["hook"]
            if self.families[base] not in (0, flow.family) or hook not in path:
                continue
            verdict = visit(base)
            if verdict is None:
                trace.append((base, base, None))
                verdict = c["policy"]
            if verdict == "drop":
                return verdict, trace
        return "accept", trace

    def event(self, key):
        base, name, index = key
        chain = self.bases[base]
        op = chain["policy"] if index is None else self.rules[name][index].op
        return dict(hook=chain["hook"], family=chain["family"], priority=chain["priority"],
                    base=base, chain=name, rule=index, op=op)


IMPORTS = """-- SPDX-License-Identifier: Apache-2.0
from Prim.Native.String use String
from Rattle.check_acl.crate.proofs.Execution use
  Frame, Base, Code, branch, leave, verdict, jump, guarded, unconditional, run, execute, ordered, same_trace, agrees
from Rattle.check_acl.crate.proofs.Interfaces use pair, any_side, other, named, in_zone, no_side
from Rattle.check_acl.crate.proofs.Network use header_ok
from std.Bool use Bool, true, false
from std.Path use refl, sym, ◌≡◌, ◌∙◌
from std.List use List, [], ◌∷◌
"""


def items(xs):
    return " ∷ ".join([*map(str, xs), "[]"])


def boolean(value):
    return "true" if value else "false"


def normalize(p, flow, prefix, raw):
    """Share chain suffixes so a sequence of jumps needs linear source space."""
    events, names, lines = {}, [], []

    def event(key):
        if key not in events:
            events[key] = len(names)
            desc = p.event(key)
            names.append(json.dumps("/".join(str(v) for v in desc.values())))
        return events[key]

    def code(name):
        if name in memo:
            return memo[name]
        rest = "leave"
        for n in reversed(range(len(p.rules[name]))):
            r = p.rules[name][n]
            test = f"(guarded {entry_term(r.guard)})" if r.guard else "unconditional"
            if r.op in VERDICTS:
                hit = f"(verdict {boolean(r.op == 'accept')})"
            elif r.op == "return":
                hit = "leave"
            elif r.op == "continue":
                hit = rest
            else:
                target = code(r.target)
                hit = f"(jump {target} {rest})" if r.op == "jump" else target
            index = event((base, name, n))
            label = f"{prefix}_code_{index}"
            lines.append(f"abbrev {label} : Code\n{label} = branch {index} {test} {hit} {rest}")
            rest = label
        memo[name] = rest
        return rest

    schedule = []
    for base in p.order:
        memo = {}
        c = p.bases[base]
        schedule.append(f"record {{ family = {p.families[base]}; hook = {HOOKS.index(c['hook'])+1}; "
                        f"priority = {c['priority']+2**31}; policy = {boolean(c['policy'] == 'accept')}; "
                        f"event = {event((base,base,None))}; body = {code(base)} }}")
    s, d, sp, dp = flow.point
    frame = (f"record {{ path = pair {flow.i} {flow.o}; zones = {items(p.inv.assignments)}; "
             f"header = record {{ family = {flow.family}; fragment = false; packet = record {{ "
             f"src = {s}; dst = {d}; protocol = {PROTOCOLS[flow.family][flow.proto]}; "
             f"sport = {sp}; dport = {dp} }} }} }}")
    entries = [json.dumps(k+"/"+p.inv.zones[v-2]) for k, v in zip(p.inv.names, p.inv.assignments)]
    hashes = items(json.dumps(digest(raw[k])) for k in ("snapshot", "query"))
    for suffix, ty, value in (("packet", "Frame", frame), ("bases", "List Base", items(schedule)),
                              ("hashes", "List String", hashes), ("expected", "Bool", boolean(flow.expected == "accept")),
                              ("labels", "List String", items(names)), ("inventory", "List String", items(entries))):
        lines.append(f"abbrev pub {prefix}_{suffix} : {ty}\n{prefix}_{suffix} = {value}")
    return "\n".join(lines)+"\n", events


def parse(raw):
    program = Program(decode_input(raw["snapshot"])[1])
    return program, packet(program.inv, decode_input(raw["query"])[1])


def proof(raw, actual, trace):
    p, flow = parse(raw)
    model, events = normalize(p, flow, "model", raw)
    result = f"record {{ accept = {boolean(actual == 'accept')}; trace = {items(events[k] for k in trace)} }}"
    term = IMPORTS + model + f"""
pub valid : header_ok model_packet.header ≡ true
valid = refl
pub sorted : ordered model_packet 0 0 model_bases ≡ true
sorted = refl
pub observed : execute model_packet model_bases ≡ {result}
observed = refl
pub reference : run model_packet model_bases ≡ {result}
reference = sym (same_trace model_packet model_bases) ∙ observed
pub matches_query : agrees model_expected (run model_packet model_bases) ≡ {boolean(actual == flow.expected)}
matches_query = refl
"""
    p, flow = parse(raw)
    submitted, _ = normalize(p, flow, "input", raw)
    binding = IMPORTS + """from Rattle.check_acl.crate.proofs.Certificate use
  model_packet, model_bases, model_labels, model_inventory, model_hashes, model_expected, observed, reference, matches_query
""" + submitted
    for field in ("packet", "bases", "labels", "inventory", "hashes", "expected"):
        binding += f"pub bound_{field} : input_{field} ≡ model_{field}\nbound_{field} = refl\n"
    binding += f"""
pub bound : ordered input_packet 0 0 input_bases ≡ true
bound = refl
pub checked : run input_packet input_bases ≡ {result}
checked = reference
pub compiled : execute input_packet input_bases ≡ {result}
compiled = observed
pub confirmed : agrees input_expected (run input_packet input_bases) ≡ {boolean(actual == flow.expected)}
confirmed = matches_query
"""
    return term, binding


def verify(raw):
    p, flow = parse(raw)
    actual, trace = p.evaluate(flow)
    term, binding = proof(raw, actual, trace)
    evidence = checked_evidence(term, binding, raw, profile="execution")
    return {"schema": "execution/v1", "status": "MATCH" if actual == flow.expected else "FAIL",
            "query": decode_input(raw["query"])[1], "verdict": actual,
            "path": list(PATHS[direction(flow.i, flow.o)]),
            "trace": [p.event(k) for k in trace], **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("query", type=Path)
    args = parser.parse_args()
    try:
        result = verify({k: read_input(getattr(args, k))[0] for k in ("snapshot", "query")})
    except (ValueError, Exhausted, OSError, RecursionError, subprocess.TimeoutExpired) as exc:
        result = {"status": "UNKNOWN", "reason": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"MATCH": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
