# SPDX-License-Identifier: Apache-2.0
"""Check an ACL change using AnTT. Run from the project root."""
import argparse
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from acl_diff import Exhausted, read_input
from certificate import certificate

WORK = Path(".work")
COVERAGE = Path("checks/proofs/Coverage.antt")
BUILD = '''load("@rattle//bazel:rules.bzl", "rattle_library")
rattle_library(name = "check_acl", deps = ["//:rattle_net_acl"])
'''
MODULES = "pub mod Coverage\npub mod Certificate\n"


def digest(data):
    return sha256(data).hexdigest()


def check_term(term):
    """Check only a data-independent library with a generated proof module."""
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
            proofs / "Certificate.antt": term.encode(),
        }
        for path, data in files.items():
            path.write_bytes(data)
        # No paths or values from JSON are passed as commands, names or options.
        target = f"//{package}:check_acl"
        command = ["bash", "-euo", "pipefail", "-c",
                   'source scripts/toolchain.sh; build "$1"', "proof", target]
        run = subprocess.run(command, capture_output=True, timeout=90)
        if run.returncode:
            return None, run.stdout + run.stderr
        base = Path("bazel-bin") / package
        if any(path.read_bytes() != data for path, data in files.items()):
            raise ValueError("proof inputs changed while checking")
        if not all((base / f"check_acl.{suffix}").stat().st_size for suffix in ("theorem", "typing")):
            raise ValueError("missing theorem or typing evidence")
        return digest(files[proofs / "Coverage.antt"]), b""


def verify(current, candidate, operator, budget):
    inputs = {name: read_input(path) for name, path in
              (("current", current), ("candidate", candidate), ("operator", operator))}
    report, term = certificate(inputs["current"][1], inputs["candidate"][1],
                               inputs["operator"][1], budget)
    WORK.mkdir(exist_ok=True)
    with (WORK / "verify.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        coverage, log = check_term(term)
        if coverage is None:
            (WORK / "proof-error.log").write_bytes(log)
            raise ValueError("AnTT check incomplete or rejected, see .work/proof-error.log")
        raw = term.encode()
        path = WORK / (digest(raw) + ".antt")
        path.write_bytes(raw)
        return {"status": report["status"], "violations": report["violations"],
                "certificate": str(path), "coverage_sha256": coverage,
                "input_sha256": {name: digest(data) for name, (data, _) in inputs.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--operator", required=True, type=Path)
    parser.add_argument("--budget", type=int, default=1_000_000)
    args = parser.parse_args()
    try:
        result = verify(args.current, args.candidate, args.operator, args.budget)
    except (Exhausted, OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as error:
        result = {"status": "UNKNOWN", "reason": str(error)}
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"PASS": 0, "FAIL": 1, "UNKNOWN": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
