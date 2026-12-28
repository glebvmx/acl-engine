# SPDX-License-Identifier: Apache-2.0
"""Offline, bounded IPv4 comparison. No network or configuration writes."""
import argparse
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from itertools import pairwise
import json
from math import prod
import os
from pathlib import Path
import stat
import sys

PROTOCOLS = ("tcp", "udp", "icmp")
SETS = ("exceptions", "management", "forbidden")
MAX_BYTES = 1024 * 1024
MAX_RULES = 1024
MAX_BUDGET = 10_000_000
IP_END = 2**32
PORT_END = 2**16


@dataclass(frozen=True)
class Rule:
    index: int
    permit: bool
    protocol: str
    bounds: tuple  # half-open intervals in src, dst, sport, dport order

    @property
    def volume(self):
        return prod(end - start for start, end in self.bounds)


def cidr(value):
    if type(value) is not str or value.count("/") != 1:
        raise ValueError("expected an IPv4 CIDR")
    address, prefix = value.split("/")
    if not prefix.isascii() or not prefix.isdecimal() or len(prefix) > 2:
        raise ValueError("expected an IPv4 prefix length")
    block = IPv4Network((IPv4Address(address), int(prefix)), strict=False)
    lo = int(block.network_address)
    return lo, lo + block.num_addresses


def interval(value):
    if (type(value) is not list or len(value) != 2
            or not all(type(v) is int for v in value)
            or not 0 <= value[0] <= value[1] < PORT_END):
        raise ValueError("expected an inclusive [min, max] port interval")
    return value[0], value[1] + 1


def parse_rule(index, row):
    fields = {"protocol", "src", "dst", "action"}
    if type(row) is not dict or row.get("protocol") not in PROTOCOLS:
        raise ValueError("expected a tcp, udp or icmp rule")
    proto = row["protocol"]
    if proto != "icmp":
        fields.update(("sport", "dport"))
    if set(row) != fields or row["action"] not in ("permit", "deny"):
        raise ValueError("missing or unsupported field or action")
    ports = ((0, 1), (0, 1)) if proto == "icmp" else (
        interval(row["sport"]), interval(row["dport"]))
    return Rule(index, row["action"] == "permit", proto,
                (cidr(row["src"]), cidr(row["dst"]), *ports))


def parse_acl(rows, name):
    if type(rows) is not list or len(rows) > MAX_RULES:
        raise ValueError(f"{name} must be an array of at most {MAX_RULES} rules")
    rules = []
    for index, row in enumerate(rows):
        try:
            rules.append(parse_rule(index, row))
        except ValueError as error:
            raise ValueError(f"{name} rule {index} / {error}") from error
    return rules


class Exhausted(Exception):
    pass


def cells(policies, budget):
    """Only rules still matching the earlier dimensions can add new cuts."""
    def spend(n):
        nonlocal budget
        budget -= n
        if budget < 0:
            raise Exhausted

    def split(groups, limits, point, volume):
        if not limits:
            yield point, volume, [rules[0] if rules else None for rules in groups]
            return
        dim = len(point)
        cost = 1 + sum(map(len, groups))
        spend(cost)
        cuts = {0, limits[0]}
        for rules in groups:
            for rule in rules:
                cuts.update(rule.bounds[dim])
        for lo, end in pairwise(sorted(cuts)):
            spend(cost)
            active = [[rule for rule in rules
                       if rule.bounds[dim][0] <= lo < rule.bounds[dim][1]]
                      for rules in groups]
            yield from split(active, limits[1:], (*point, lo), volume * (end - lo))

    for proto in PROTOCOLS:
        spend(1 + sum(map(len, policies)))
        groups = [[r for r in rules if r.protocol == proto] for rules in policies]
        ports = 1 if proto == "icmp" else PORT_END
        for point, volume, winners in split(groups, (IP_END, IP_END, ports, ports), (), 1):
            yield proto, point, volume, winners


def witness(proto, point, winners):
    src, dst, sport, dport = point
    def decision(rule):
        return {"action": "permit" if rule and rule.permit else "deny",
                "index": rule.index if rule else None}
    return {"src": str(IPv4Address(src)), "dst": str(IPv4Address(dst)),
            "protocol": proto, "sport": sport, "dport": dport,
            "previous": decision(winners[0]), "candidate": decision(winners[1])}


def violations_at(winners):
    a, b, e, m, f = (bool(rule and rule.permit) for rule in winners)
    if b and not a and not e:
        yield "unauthorized"
    if m and not b:
        yield "missing_management"
    if b and f:
        yield "isolation_violation"


def parse_policies(current, candidate, guard, budget):
    if type(guard) is not dict or set(guard) != set(SETS):
        raise ValueError("operator file must define exceptions, management and forbidden")
    if type(budget) is not int or not 1 <= budget <= MAX_BUDGET:
        raise ValueError(f"budget must be in 1..{MAX_BUDGET}")
    policies = [parse_acl(current, "current"), parse_acl(candidate, "candidate")]
    policies.extend(parse_acl(guard[name], name) for name in SETS)
    return policies


def compare(current, candidate, guard, budget=1_000_000):
    policies = parse_policies(current, candidate, guard, budget)
    effective = [0] * len(candidate)
    expanded = removed = covered = count = 0
    violations, changes = {}, {}
    try:
        for proto, point, volume, winners in cells(policies, budget):
            count += 1
            covered += volume
            a, b = (bool(rule and rule.permit) for rule in winners[:2])
            if winners[1]:
                effective[winners[1].index] += volume
            if b != a:
                if b:
                    expanded += volume
                else:
                    removed += volume
                key = "added" if b else "removed"
                if key not in changes:
                    changes[key] = witness(proto, point, winners)
            for name in violations_at(winners):
                if name not in violations:
                    violations[name] = witness(proto, point, winners)
    except Exhausted:
        return {"status": "UNKNOWN", "reason": "budget exhausted", "cells": count}
    if covered != IP_END**2 * (2 * PORT_END**2 + 1):
        return {"status": "UNKNOWN", "reason": "incomplete coverage"}
    shadows = [{"index": rule.index, "shadow": "partial" if size else "full"}
               for rule, size in zip(policies[1], effective) if size != rule.volume]
    # Decimal strings keep exact counts when read by clients using IEEE doubles.
    return {"status": "FAIL" if violations else "PASS", "cells": count,
            "equivalent": not changes, "added": str(expanded), "removed": str(removed),
            "changes": changes, "violations": violations, "candidate_shadowing": shadows}


def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON key")
        result[name] = value
    return result


def read_input(path):
    # A FIFO can block on open, before a check on the descriptor is possible.
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK | os.O_NOCTTY)) as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("ACL input must be a regular file")
        data = stream.read(MAX_BYTES + 1)
    return decode_input(data)


def decode_input(data):
    if len(data) > MAX_BYTES:
        raise ValueError("file exceeds 1 MiB")
    return data, json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def load(path):
    return read_input(path)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator", required=True, type=Path)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        report = compare(load(args.current), load(args.candidate),
                         load(args.operator), args.budget)
    except (ValueError, OSError, RecursionError) as error:
        report = {"status": "UNKNOWN", "reason": str(error)}
    print(json.dumps(report, sort_keys=True, indent=2))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
