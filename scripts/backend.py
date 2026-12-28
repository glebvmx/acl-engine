# SPDX-License-Identifier: Apache-2.0
"""One-use, in-process approval for the nft-input-ipv4/v1 profile."""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading

from acl_diff import Exhausted, decode_input, parse_acl, read_input, unique
from certificate import certificate, rule_term
import input_model
import nft_policy as nft
import prove

PROFILE = "nft-input-ipv4/v1"
SUPPORTED = {
  "id": "nft-input-ipv4/v1",
  "scope": "exclusive-ruleset",
  "table": "ip rattle_acl",
  "chain": "incoming",
  "hook": "input",
  "priority": 0,
  "policy": "drop",
  "protocols": ["tcp", "udp", "icmp"],
  "fragment_mask": 16383,
  "visible_fragments": "drop",
  "excluded": ["ip6", "forward", "output", "conntrack", "NAT", "routing", "marks", "sets", "extra-chains", "other-tables"]
}
PROFILE_PATH = Path("profiles/nft-input-ipv4-v1.json")
INPUTS = ("current", "candidate", "operator", "running")
MODELS = ("Coverage", "Network", "Interfaces", "Profile", "Execution", "Backend", "Input", "PacketSets")
IMPORTS = """from Rattle.check_acl.crate.proofs.Backend use transaction, Corresponds, correct, compose, SafeChange
from Rattle.rattle_net_acl.specs use Rule
from std.List use List
from std.Bool use true, false
from std.Path use ◌≡◌
"""


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def decode(data, *, listing):
    """Recover comparison blocks without consulting the ACL or generator."""
    if type(data) is not bytes or len(data) > 4 << 20:
        raise ValueError("invalid table size")
    root = nft.fields(json.loads(data.decode("utf-8"), object_pairs_hook=unique), "nftables")["nftables"]
    nft.require(type(root) is list and 5 <= len(root) <= 1029)
    if listing:
        meta = nft.fields(root[0], "metainfo")["metainfo"]
        nft.fields(meta, "version release_name json_schema_version")
        nft.require(type(meta["version"]) is str and type(meta["release_name"]) is str
                    and nft.number(meta["json_schema_version"], 1) == 1)
        handles = []
        for obj in root[2:]:
            nft.require(type(obj) is dict and len(obj) == 1)
            body = next(iter(obj.values()))
            nft.require(type(body) is dict)
            handles.append(nft.number(body.get("handle"), 2**64-1))
        nft.require(0 not in handles and len(handles) == len(set(handles)))
    rows = []
    for obj in root[4:-1]:
        entity = obj if listing else nft.fields(obj, "add")["add"]
        rule = nft.fields(entity, "rule")["rule"]
        nft.require(type(rule) is dict and type(rule.get("expr")) is list)
        expr = rule["expr"]
        nft.require(len(expr) in (5, 6) and expr[-1] in ({"accept": None}, {"drop": None}))
        row = {"action": "permit" if "accept" in expr[-1] else "deny",
               "src": str(nft.network(nft.operand(expr[0], "ip", "saddr"))),
               "dst": str(nft.network(nft.operand(expr[1], "ip", "daddr")))}
        if len(expr) == 5:
            nft.require(nft.number(nft.operand(expr[2], "ip", "protocol"), 255) == 1)
            row["protocol"] = "icmp"
        else:
            item = nft.fields(nft.fields(expr[2], "match")["match"], "op left right")
            proto = nft.fields(nft.fields(item["left"], "payload")["payload"], "protocol field")["protocol"]
            nft.require(proto in ("tcp", "udp"))
            row.update(protocol=proto, sport=nft.interval(nft.operand(expr[2], proto, "sport")),
                       dport=nft.interval(nft.operand(expr[3], proto, "dport")))
        rows.append(row)
    # Check the complete envelope too, including guard, terminator, exact
    # field sets, counters and hooks. No other table may be present.
    nft.check(rows, data, listing=listing)
    return rows


def check_readback(batch, listing):
    """Check the whole post-apply listing before acknowledging a commit."""
    if decode(batch, listing=False) != decode(listing, listing=True):
        raise ValueError("kernel readback differs from approved transaction")


def terms(rows):
    return " ∷ ".join([*(rule_term(r) for r in parse_acl(rows, "decoded")), "[]"])


def attach(link, running, proposed):
    link = IMPORTS + link
    for key, rows in (("current", running), ("candidate", proposed)):
        link += (f"\nabbrev pub decoded_{key} : List Rule\ndecoded_{key} = {terms(rows)}\n"
                 f"pub equal_{key} : decoded_{key} ≡ (normalized submitted).{key}\nequal_{key} = refl\n"
                 f"pub lower_{key} : Corresponds (normalized submitted).{key} (transaction decoded_{key})\n"
                 f"lower_{key} = correct decoded_{key}\n")
    return link + """
pub authorized : SafeChange (normalized submitted) (transaction decoded_current) (transaction decoded_candidate)
authorized = compose (normalized submitted) (transaction decoded_current) (transaction decoded_candidate)
  submitted_safe refl refl lower_current lower_candidate
"""


def components():
    profile = PROFILE_PATH.read_bytes()
    spec = decode_input(profile)[1]
    if canonical(spec) != canonical(SUPPORTED):
        raise ValueError("unsupported backend profile")
    paths = [Path(f"checks/proofs/{m}.antt") for m in MODELS]
    paths += [Path(x) for x in ("specs/Lib.antt", "scripts/toolchain.sh", "scripts/nft_policy.py",
                                "scripts/backend.py", "scripts/prove.py", "scripts/input_model.py",
                                "scripts/certificate.py", "scripts/acl_diff.py", ".bazelversion")]
    root = os.environ.get("RATTLE_ROOT")
    if not root:
        raise ValueError("missing pinned toolchain")
    checksum = hashlib.sha256()
    with (Path(root)/"build/rattle").open("rb") as binary:
        for block in iter(lambda: binary.read(1 << 20), b""):
            checksum.update(block)
    compiler = checksum.hexdigest()
    return {"profile": PROFILE, "profile_sha256": prove.digest(profile),
            "compiler_sha256": compiler,
            "model_sha256": {str(p): prove.digest(p.read_bytes()) for p in paths}}


def snapshot(raw, generation):
    if (type(raw) is not dict or set(raw) != set(INPUTS)
            or any(type(v) is not bytes for v in raw.values())
            or type(generation) is not int or generation < 1):
        raise ValueError("incomplete backend snapshot")
    return {"generation": generation, "input_sha256": {k: prove.digest(v) for k, v in raw.items()}}


@dataclass(frozen=True)
class Decision:
    report: dict
    approval: object = None


class _Approval:
    """Local capability. A serialized report cannot be used as an approval."""
    def __init__(self, report, batch, paths):
        self._lock = threading.Lock()
        self._seal = prove.digest(canonical(report))
        self._batch = batch
        self._paths = paths

    def __copy__(self):
        raise TypeError("approval cannot be copied")

    def consume(self, raw, generation, report):
        with self._lock:
            batch, self._batch = self._batch, None
        if batch is None:
            raise ValueError("approval already consumed")
        if (prove.digest(canonical(report)) != self._seal or report["snapshot"] != snapshot(raw, generation)
                or components() != report["components"] or prove.digest(batch) != report["transaction_sha256"]):
            raise ValueError("stale approval")
        for name, file in self._paths.items():
            if file.is_symlink() or not file.is_file() or prove.digest(file.read_bytes()) != report["proof_sha256"][name]:
                raise ValueError("missing or changed proof evidence")
        return batch


def verify(raw, generation, budget=1_000_000):
    raw = dict(raw)
    state = snapshot(raw, generation)
    if type(budget) is not int or not 1 <= budget <= 10_000_000:
        raise ValueError("invalid budget")
    sources = components()
    data = {k: decode_input(raw[k])[1] for k in INPUTS[:3]}
    running = decode(raw["running"], listing=True)
    nft.check(data["current"], raw["running"], listing=True)
    result, term = certificate(data["current"], data["candidate"], data["operator"], budget)
    link = input_model.binding({k: raw[k] for k in INPUTS[:3]}, result)
    if result["status"] != "PASS":
        return Decision({**result, **prove.checked_evidence(term, link, raw)})
    batch = nft.encode(data["candidate"])
    proposed = decode(batch, listing=False)
    nft.check(data["candidate"], batch)
    link = attach(link, running, proposed)
    evidence = prove.checked_evidence(term, link, raw, profile="backend")
    if sources != components() or evidence["input_sha256"] != state["input_sha256"]:
        raise ValueError("model or inputs changed during verification")
    paths = {k: Path(evidence[k]) for k in ("certificate", "binding")}
    proofs = {"certificate": prove.digest(term.encode()), "binding": prove.digest(link.encode())}
    if any(f.is_symlink() or prove.digest(f.read_bytes()) != proofs[k] for k, f in paths.items()):
        raise ValueError("missing proof")
    report = {"schema": "rattle-nft-approval/v1", "status": "PASS", "snapshot": state,
              "components": sources, "proof_sha256": proofs, "transaction_sha256": prove.digest(batch)}
    return Decision(report, _Approval(report, batch, paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in INPUTS:
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--generation", type=int, required=True)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        raw = {k: read_input(getattr(args, k))[0] for k in INPUTS}
        report = verify(raw, args.generation, args.budget).report
    except (ValueError, Exhausted, OSError, RecursionError, subprocess.TimeoutExpired) as exc:
        report = {"status": "UNKNOWN", "reason": str(exc)}
    print(json.dumps(report, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[report["status"]]


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, prove.cancel_check)
    sys.exit(main())
