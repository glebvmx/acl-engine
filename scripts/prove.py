# SPDX-License-Identifier: Apache-2.0
"""Check an ACL change using AnTT. Run from the project root."""
import argparse
import base64
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory

from acl_diff import Exhausted, MAX_BYTES, decode_input, read_input, unique
from certificate import certificate
from input_model import binding
import nft_policy

WORK = Path(".work")
COVERAGE = Path("checks/proofs/Coverage.antt")
SETS = Path("checks/proofs/PacketSets.antt")
INPUT = Path("checks/proofs/Input.antt")
BUILD = '''load("@rattle//bazel:rules.bzl", "rattle_library")
rattle_library(name = "check_acl", deps = ["//:rattle_net_acl"])
'''
MODULES = "pub mod Coverage\npub mod PacketSets\npub mod Input\npub mod Certificate\npub mod Binding\n"


def digest(data):
    return sha256(data).hexdigest()


def run_check(command, timeout):
    # The shell launches the build client. Neither may outlive the proof lock.
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as child:
        try:
            stdout, stderr = child.communicate(timeout=timeout)
        except BaseException:
            # Also handle cancellation from the Go caller. Kill the entire
            # private process group before deleting the temporary package.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.communicate()
            raise
        return subprocess.CompletedProcess(command, child.returncode, stdout, stderr)


def check_term(term, link, *, shadow=False, profile=False):
    """Type-check the claim and the independent input binding in the same target."""
    with TemporaryDirectory(dir=WORK, prefix="proof_") as tmp:
        package = Path(tmp).absolute().relative_to(Path.cwd())
        source = package / "src"
        proofs = package / "proofs"
        source.mkdir()
        proofs.mkdir()
        files = {
            package / "BUILD.bazel": BUILD.encode(),
            source / "lib.rt": b"#![total]\n",
            proofs / "Lib.antt": MODULES.encode(),
            proofs / "Coverage.antt": COVERAGE.read_bytes(),
            proofs / "Input.antt": INPUT.read_bytes(),
            proofs / "PacketSets.antt": SETS.read_bytes(),
            proofs / "Certificate.antt": term.encode(),
            proofs / "Binding.antt": link.encode(),
        }
        if shadow:
            files[proofs / "Lib.antt"] += b"pub mod Shadow\n"
            files[proofs / "Shadow.antt"] = Path("checks/proofs/Shadow.antt").read_bytes()
        if profile:
            modules = ["Network", "Interfaces", "Profile"]
            if profile in ("execution", "backend"):
                modules.append("Execution")
            if profile == "backend":
                modules.extend(("Backend", "PacketSets", "Input"))
            if profile == "tracking":
                modules.append("Tracking")
            if profile == "translation":
                modules.append("Translation")
            if profile == "routing":
                modules.append("Routing")
            for module in modules:
                files[proofs / f"{module}.antt"] = Path(f"checks/proofs/{module}.antt").read_bytes()
            files[proofs / "Lib.antt"] = "".join(
                f"pub mod {m}\n" for m in ("Coverage", *modules, "Certificate", "Binding")).encode()
            if profile != "backend":
                for module in ("Input", "PacketSets"):
                    del files[proofs / f"{module}.antt"]
        for path, data in files.items():
            path.write_bytes(data)
        # No paths or values from JSON are passed as commands, names or options.
        target = f"//{package}:check_acl"
        command = ["bash", "-euo", "pipefail", "-c",
                   'source scripts/toolchain.sh; build "$1"', "proof", target]
        run = run_check(command, timeout=90)
        if run.returncode:
            return None, run.stdout + run.stderr
        base = Path("bazel-bin") / package
        if any(path.read_bytes() != data for path, data in files.items()):
            raise ValueError("proof inputs changed while checking")
        if not all((base / f"check_acl.{suffix}").stat().st_size for suffix in ("theorem", "typing")):
            raise ValueError("missing theorem or typing evidence")
        hashes = {"coverage_sha256": digest(files[proofs / "Coverage.antt"])}
        if profile:
            for module in modules:
                hashes[module.lower() + "_sha256"] = digest(files[proofs / f"{module}.antt"])
        else:
            hashes.update(packet_sets_sha256=digest(files[proofs / "PacketSets.antt"]),
                          input_model_sha256=digest(files[proofs / "Input.antt"]))
        if shadow:
            hashes["shadow_sha256"] = digest(files[proofs / "Shadow.antt"])
        return hashes, b""


def save_term(term):
    data = term.encode()
    path = WORK / (digest(data) + ".antt")
    try:
        with path.open("xb") as stream:
            stream.write(data)
    except FileExistsError:
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise ValueError("conflicting proof evidence")
    return str(path)


def checked_evidence(term, link, snapshots, *, shadow=False, profile=False):
    WORK.mkdir(exist_ok=True)
    with (WORK / "verify.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        hashes, log = check_term(term, link, shadow=shadow, profile=profile)
        if hashes is None:
            (WORK / "proof-error.log").write_bytes(log)
            raise ValueError("AnTT check incomplete or rejected, see .work/proof-error.log")
        return {"certificate": save_term(term), "binding": save_term(link), **hashes,
                "input_sha256": {name: digest(data) for name, data in snapshots.items()}}


def snapshot_inputs(stream):
    """The local Go adapter sends one bounded JSON object of base64 strings."""
    limit = 4 * MAX_BYTES + 128
    body = stream.read(limit + 1)
    if len(body) > limit:
        raise ValueError("oversized snapshot")
    raw = json.loads(body.decode("utf-8"), object_pairs_hook=unique)
    if type(raw) is not dict or set(raw) != {"current", "candidate", "operator"}:
        raise ValueError("invalid snapshot fields")
    inputs = {}
    for name, value in raw.items():
        if type(value) is not str:
            raise ValueError("expected base64 input")
        data = base64.b64decode(value, validate=True)
        if base64.b64encode(data).decode("ascii") != value:
            raise ValueError("noncanonical snapshot encoding")
        inputs[name] = decode_input(data)
    return inputs


def verify(current, candidate, operator, budget, *, equivalent=False, nft=False):
    if nft and equivalent:
        raise ValueError("nftables output requires operator verification")
    if equivalent != (operator is None):
        raise ValueError("choose an operator policy or equivalence")
    inputs = {"current": read_input(current), "candidate": read_input(candidate)}
    if not equivalent:
        inputs["operator"] = read_input(operator)
    return check_inputs(inputs, budget, equivalent=equivalent, nft=nft)


def check_inputs(inputs, budget, *, equivalent=False, nft=False):
    current, candidate = inputs["current"][1], inputs["candidate"][1]
    if equivalent:
        report, term = certificate(current, candidate, None, budget, equivalent=True)
    else:
        report, term = certificate(current, candidate, inputs["operator"][1], budget)
    snapshots = {name: value[0] for name, value in inputs.items()}
    link = binding(snapshots, report, equivalent=equivalent)
    evidence = checked_evidence(term, link, snapshots)
    if equivalent:
        directions = {"unauthorized": "added", "missing_management": "removed"}
        if not report["violations"].keys() <= directions.keys():
            raise ValueError("invalid comparison witness")
        changes = {directions[k]: v for k, v in report["violations"].items()}
        return {"status": "DIFFERENT" if changes else "EQUIVALENT", "changes": changes, **evidence}
    if nft and report["status"] == "PASS":
        # Use the independent projection of the immutable candidate snapshot.
        rows = json.loads(snapshots["candidate"].decode("utf-8"), object_pairs_hook=unique)
        data = nft_policy.encode(rows)
        nft_policy.check(rows, data)
        return {"schema": "rattle-acl-engine/v1", "status": "PASS",
                "input_sha256": evidence["input_sha256"],
                "ruleset": base64.b64encode(data).decode("ascii"), "ruleset_sha256": digest(data),
                "binding_sha256": Path(evidence["binding"]).stem,
                "certificate_sha256": Path(evidence["certificate"]).stem}
    return {**report, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path, nargs="?")
    parser.add_argument("candidate", type=Path, nargs="?")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--operator", type=Path, help="check the operator's invariants")
    mode.add_argument("--equivalent", action="store_true", help="compare permit sets in both directions")
    mode.add_argument("--snapshot", action="store_true", help="read the Go adapter snapshot from stdin")
    parser.add_argument("--nft", action="store_true", help="include a checked nftables transaction on PASS")
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        if args.snapshot:
            if args.current or args.candidate or not args.nft:
                raise ValueError("snapshot mode requires --nft and no file arguments")
            result = check_inputs(snapshot_inputs(sys.stdin.buffer), args.budget, nft=True)
        else:
            if not args.current or not args.candidate:
                raise ValueError("two ACL paths are required")
            result = verify(args.current, args.candidate, args.operator, args.budget,
                            equivalent=args.equivalent, nft=args.nft)
    except (Exhausted, OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        result = {"status": "UNKNOWN", "reason": str(error)}
    if args.nft:
        print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "EQUIVALENT": 0, "DIFFERENT": 1, "UNKNOWN": 2}[result["status"]]


def cancel_check(signum, frame):
    # Selectors may consume InterruptedError while waiting for child output.
    raise ValueError("verification cancelled")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel_check)
    sys.exit(main())
