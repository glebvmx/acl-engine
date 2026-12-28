# SPDX-License-Identifier: Apache-2.0
"""Render and independently check the supported nftables JSON subset offline."""
from ipaddress import IPv4Address, IPv4Network
import json

from acl_diff import parse_acl, unique


def encode(rows):
    """Produce a single transaction for one dedicated IPv4 input table."""
    rules = parse_acl(rows, "candidate")
    table = {"family": "ip", "name": "rattle_acl"}
    chain = {"family": "ip", "table": "rattle_acl", "name": "incoming",
             "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}
    commands = [{"destroy": {"table": table}}, {"add": {"table": table}}, {"add": {"chain": chain}}]

    def emit(expressions):
        rule = {"family": "ip", "table": "rattle_acl", "chain": "incoming", "expr": expressions}
        commands.append({"add": {"rule": rule}})

    def match(protocol, field, value):
        return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}},
                          "right": value}}

    def address(interval):
        lo, end = interval
        ip = str(IPv4Address(lo))
        width = 33 - (end - lo).bit_length()
        return ip if width == 32 else {"prefix": {"addr": ip, "len": width}}

    def ports(interval):
        lo, end = interval
        return lo if lo + 1 == end else {"range": [lo, end - 1]}

    # Reject a visible More Fragments bit or nonzero fragment offset.
    emit([{"match": {"op": "!=", "left": {"&": [
        {"payload": {"protocol": "ip", "field": "frag-off"}}, 16383]}, "right": 0}},
          {"counter": None}, {"drop": None}])
    for rule in rules:
        src, dst, sp, dp = rule.bounds
        expr = [match("ip", "saddr", address(src)), match("ip", "daddr", address(dst))]
        if rule.protocol == "icmp":
            expr.append(match("ip", "protocol", 1))
        else:
            expr.extend([match(rule.protocol, "sport", ports(sp)), match(rule.protocol, "dport", ports(dp))])
        emit(expr + [{"counter": None}, {"accept" if rule.permit else "drop": None}])
    emit([{"counter": None}])
    return json.dumps({"nftables": commands}, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def require(ok):
    if not ok:
        raise ValueError("nftables ruleset differs from the supported ACL")


def number(value, high):
    require(type(value) is int and 0 <= value <= high)
    return value


def fields(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()))
    return value


def operand(term, protocol, field):
    item = fields(fields(term, "match")["match"], "op left right")
    require(item["op"] == "==" and item["left"] == {"payload": {"protocol": protocol, "field": field}})
    return item["right"]


def network(value):
    if type(value) is str:
        return IPv4Network((IPv4Address(value), 32))
    prefix = fields(fields(value, "prefix")["prefix"], "addr len")
    require(type(prefix["addr"]) is str)
    return IPv4Network((IPv4Address(prefix["addr"]), number(prefix["len"], 32)), strict=True)


def interval(value):
    if type(value) is int:
        return [number(value, 65535)] * 2
    pair = fields(value, "range")["range"]
    require(type(pair) is list and len(pair) == 2 and number(pair[0], 65535) <= number(pair[1], 65535))
    return pair


def check(rows, data, *, listing=False):
    """Check the command stream or a numeric kernel listing against original ACL fields."""
    parse_acl(rows, "candidate")
    root = fields(json.loads(data.decode("utf-8"), object_pairs_hook=unique), "nftables")["nftables"]
    require(type(root) is list and len(root) == len(rows) + 5)
    table = {"family": "ip", "name": "rattle_acl"}
    if listing:
        fields(root[0], "metainfo")
        objects = root[1:]
    else:
        require(root[0] == {"destroy": {"table": table}})
        objects = [fields(cmd, "add")["add"] for cmd in root[1:]]

    def entity(obj, name):
        body = fields(obj, name)[name]
        require(type(body) is dict)
        if listing:
            number(body.pop("handle", None), 2**64 - 1)
        return body

    require(entity(objects[0], "table") == table)
    chain = entity(objects[1], "chain")
    require(type(chain.get("prio")) is int and chain == {
        "family": "ip", "table": "rattle_acl", "name": "incoming", "type": "filter",
        "hook": "input", "prio": 0, "policy": "drop"})
    counts = []
    for index, obj in enumerate(objects[2:], -1):
        rule = entity(obj, "rule")
        expr = rule.pop("expr", None)
        require(rule == {"family": "ip", "table": "rattle_acl", "chain": "incoming"})
        require(type(expr) is list and len(expr) >= 1)
        if index != len(rows):
            permit = index >= 0 and rows[index]["action"] == "permit"
            require(expr.pop() == {"accept" if permit else "drop": None} and expr)
        counter = fields(expr.pop(), "counter")["counter"]
        if listing:
            fields(counter, "packets bytes")
            counts.append(number(counter["packets"], 2**64 - 1))
            number(counter["bytes"], 2**64 - 1)
        else:
            require(counter is None)
        if index == -1:
            require(expr == [{"match": {"op": "!=", "left": {"&": [
                {"payload": {"protocol": "ip", "field": "frag-off"}}, 0x3fff]}, "right": 0}}])
            require(type(expr[0]["match"]["right"]) is int
                    and type(expr[0]["match"]["left"]["&"][1]) is int)
        elif index == len(rows):
            require(not expr)
        else:
            row = rows[index]
            proto = row["protocol"]
            require(len(expr) == (3 if proto == "icmp" else 4))
            for n, key in enumerate(("src", "dst")):
                actual = network(operand(expr[n], "ip", ("saddr", "daddr")[n]))
                address, prefix = row[key].split("/")
                require(actual == IPv4Network((IPv4Address(address), int(prefix)), strict=False))
            if proto == "icmp":
                require(number(operand(expr[2], "ip", "protocol"), 255) == 1)
            else:
                for n, key in enumerate(("sport", "dport"), 2):
                    require(interval(operand(expr[n], proto, key)) == row[key])
    if not listing and data != encode(rows):
        raise ValueError("expected the canonical nftables transaction")
    return counts
