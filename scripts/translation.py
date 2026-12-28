# SPDX-License-Identifier: Apache-2.0
"""Verify downstream ACLs for a finite, fixed inventory of IPv4 NAT bindings."""
import argparse
from dataclasses import dataclass
from ipaddress import IPv4Address
import json
from pathlib import Path
import signal
import subprocess
import sys

from acl_diff import Exhausted, decode_input, read_input, violations_at
import profile
from prove import cancel_check, checked_evidence, digest

DEST = ("dnat", "redirect")
KINDS = (*DEST, "snat", "masquerade")
MAX_CHOICES = 128


def ipv4(s):
    if type(s) is not str:
        raise ValueError("expected IPv4 string")
    addr = IPv4Address(s)
    if addr.is_multicast or addr.is_unspecified or int(addr) == 2**32-1:
        raise ValueError("expected unicast address")
    return int(addr)


def port(n):
    if type(n) is not int or not 1 <= n <= 65535:
        raise ValueError("invalid transport port")
    return n


def reverse(point):
    s, d, sp, dp = point
    return d, s, dp, sp


@dataclass(frozen=True)
class Choice:
    i: int
    o: int
    proto: str
    kind: str
    original: tuple
    target: tuple

    def translated(self):
        s, d, sp, dp = self.original
        a, p = self.target
        return (s, a, sp, p) if self.kind in DEST else (a, d, p, dp)

    def restored(self):
        return reverse(self.original)


def mappings(inv, document):
    if (type(document) is not dict or set(document) != {"exhaustive", "addresses", "flows"}
            or document["exhaustive"] is not True):
        raise ValueError("a complete binding inventory is required")
    addresses, flows = document["addresses"], document["flows"]
    if type(addresses) is not dict or not addresses.keys() <= set(inv.names):
        raise ValueError("invalid interface addresses")
    local = {k: ipv4(v) for k, v in addresses.items()}
    if type(flows) is not list or not 1 <= len(flows) <= MAX_CHOICES:
        raise ValueError("empty or excessive flow set")
    choices, seen, replies = [], set(), set()
    for flow in flows:
        if (type(flow) is not dict or set(flow) != {"iif", "oif", "protocol", "kind", "src", "dst",
                                                    "sport", "dport", "targets"}
                or flow["protocol"] not in ("udp", "tcp") or flow["kind"] not in KINDS):
            raise ValueError("unsupported flow or rewrite")
        i = inv.names.index(flow["iif"])+2
        kind = flow["kind"]
        if kind == "redirect":
            if flow["oif"] is not None:
                raise ValueError("redirect must terminate locally")
            o = 0
        else:
            o = inv.names.index(flow["oif"])+2
        proto = flow["protocol"]
        point = (ipv4(flow["src"]), ipv4(flow["dst"]), port(flow["sport"]), port(flow["dport"]))
        if (proto, point) in seen:
            raise ValueError("duplicate original flow")
        seen.add((proto, point))
        targets = flow["targets"]
        if type(targets) is not list or not targets or len(choices)+len(targets) > MAX_CHOICES:
            raise ValueError("missing or excessive target choices")
        for target in targets:
            if type(target) is not dict or set(target) != {"address", "port"}:
                raise ValueError("missing target endpoint")
            ep = ipv4(target["address"]), port(target["port"])
            if kind in ("redirect", "masquerade"):
                side = flow["iif"] if kind == "redirect" else flow["oif"]
                if local.get(side) != ep[0]:
                    raise ValueError("unresolved interface address")
            c = Choice(i, o, proto, kind, point, ep)
            reply = proto, reverse(c.translated())
            if point == c.translated() or reply in replies:
                raise ValueError("identity mapping or ambiguous reverse tuple")
            replies.add(reply)
            choices.append(c)
    if seen.intersection(replies):
        raise ValueError("reverse tuple collides with an original flow")
    return choices


def parse(raw):
    inv, groups = profile.parse({k: v for k, v in raw.items() if k != "bindings"})
    choices = mappings(inv, decode_input(raw["bindings"])[1])
    return inv, groups, choices


def audit(inv, groups, choices):
    for index, c in enumerate(choices):
        for reply, i, o, point in ((False, c.i, c.o, c.translated()), (True, c.o, c.i, c.restored())):
            winners = [profile.lookup(inv, rs, i, o, 4, c.proto, point) for rs in groups]
            bad = {k: profile.witness(inv, i, o, 4, c.proto, point, winners) for k in violations_at(winners)}
            if bad:
                return index, reply, bad
    return None, None, {}


IMPORTS = profile.IMPORTS + """from Rattle.check_acl.crate.proofs.Translation use
  Choice, All, dnat, snat, masquerade, redirect, translated, reply, is_dnat, check, cover, reject
"""


def packet_term(proto, point):
    s, d, sp, dp = point
    return (f"record {{ src = {s}; dst = {d}; protocol = {profile.PROTOCOLS[4][proto]}; "
            f"sport = {sp}; dport = {dp} }}")


def model(raw, name):
    inv, groups, choices = parse(raw)
    lines = [profile.policy_term(inv, groups, name),
             f"pub valid_{name} : valid {name} ≡ true\nvalid_{name} = refl"]
    terms = []
    for n, c in enumerate(choices):
        key = f"{name}_binding_{n}"
        terms.append(key)
        a, p = c.target
        lines.append(f"abbrev pub {key} : Choice\n{key} = record {{ kind = {c.kind}; "
                     f"path = pair {c.i} {c.o}; original = {packet_term(c.proto,c.original)}; "
                     f"address = {a}; port = {p} }}")
        for operation, point in (("translated", c.translated()), ("reply", c.restored())):
            lines.append(f"pub {key}_{operation} : {operation} {key} ≡ {packet_term(c.proto,point)}\n"
                         f"{key}_{operation} = refl")
        lines.append(f"pub {key}_status : is_dnat {key}.kind ≡ {str(c.kind in DEST).lower()}\n"
                     f"{key}_status = refl")
    rows = " ∷ ".join([*terms, "[]"])
    hashes = " ∷ ".join([*(json.dumps(digest(raw[k])) for k in sorted(raw)), "[]"])
    lines.append(f"abbrev pub {name}_choices : List Choice\n{name}_choices = {rows}")
    lines.append(f"abbrev pub {name}_hashes : List String\n{name}_hashes = {hashes}")
    return "\n".join(lines)+"\n"


def proofs(raw, index, is_reply, bad):
    term = IMPORTS + model(raw, "policy")
    if bad:
        inv, groups, choices = parse(raw)
        c = choices[index]
        i, o = (c.o, c.i) if is_reply else (c.i, c.o)
        op = "reply" if is_reply else "translated"
        term += profile.refutation(inv, groups, bad)
        term += (f"pub exact : {op} policy_binding_{index} ≡ witness.packet\nexact = refl\n"
                 f"pub path : context ≡ pair {i} {o}\npath = refl\n"
                 "pub denied : All policy policy_choices → ⊥\ndenied = reject policy policy_choices refl\n")
        claim = "denied, witness, context"
    else:
        term += "pub approved : All policy policy_choices\napproved = cover policy policy_choices refl\n"
        claim = "approved"
    link = IMPORTS + (f"from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, "
                      f"policy_zones, policy_choices, policy_hashes, {claim}\n")
    link += model(raw, "submitted")
    for suffix in ("", "_links", "_zones", "_choices", "_hashes"):
        link += f"pub bound{suffix} : submitted{suffix} ≡ policy{suffix}\nbound{suffix} = refl\n"
    if bad:
        link += profile.witness_binding(inv, groups, bad, "submitted")
        link += "pub refused : All submitted submitted_choices → ⊥\nrefused = denied\n"
    else:
        link += "pub accepted : All submitted submitted_choices\naccepted = approved\n"
    return term, link


def describe(point):
    s, d, sp, dp = point
    return dict(src=str(IPv4Address(s)), dst=str(IPv4Address(d)), sport=sp, dport=dp)


def verify(raw):
    inv, groups, choices = parse(raw)
    index, is_reply, bad = audit(inv, groups, choices)
    term, link = proofs(raw, index, is_reply, bad)
    evidence = checked_evidence(term, link, raw, profile="translation")
    result = {"schema": "translation/v1", "status": "FAIL" if bad else "PASS",
              "choice_count": len(choices), "violations": bad, **evidence}
    if bad:
        c = choices[index]
        result.update(choice=index, kind=c.kind, dnat=c.kind in DEST, reply=is_reply,
                      original=describe(c.original), translated=describe(c.translated()),
                      reverse_input=describe(reverse(c.translated())), restored=describe(c.restored()))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator", type=Path, required=True)
    parser.add_argument("--bindings", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = verify({k: read_input(getattr(args, k))[0] for k in ("current", "candidate", "operator", "bindings")})
    except (ValueError, Exhausted, OSError, RecursionError, subprocess.TimeoutExpired) as exc:
        result = {"status": "UNKNOWN", "reason": str(exc)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
