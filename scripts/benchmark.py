# SPDX-License-Identifier: Apache-2.0
"""Run the EDGE-IN proof matrix serially on Linux. Reports JSON Lines."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from scale import edge_in


def peak_kib(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except (OSError, UnicodeError):
        pass
    return 0


def rattle_peak(base):
    # Bazel builds in a persistent server. Its sandboxed compiler is not a
    # child of prove.py. Count only Rattle processes under this output base.
    peak = 0
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if proc.stat().st_uid != os.getuid() or (proc / "comm").read_bytes() != b"rattle\n":
                continue
            if Path(os.readlink(proc / "cwd")).is_relative_to(base):
                peak = max(peak, peak_kib(proc.name))
        except OSError:
            pass
    return peak


def measure(folder, case, budget):
    paths = [folder / (name + ".json") for name in ("current", case, "operator")]
    cmd = [sys.executable, "-BEs", "scripts/prove.py", str(paths[0]), str(paths[1]),
           "--operator", str(paths[2]), "--budget", str(budget)]
    base = next(p.parent for p in Path("bazel-bin").resolve().parents if p.name == "execroot")
    cli = compiler = 0
    start = time.monotonic()
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as child:
        while child.poll() is None:
            cli = max(cli, peak_kib(child.pid))
            compiler = max(compiler, rattle_peak(base))
            time.sleep(0.025)
        output, _ = child.communicate()
    elapsed = time.monotonic() - start
    report = json.loads(output)
    result = {"case": case, "budget": budget, "status": report["status"],
              "seconds": round(elapsed, 3), "cli_peak_kib": cli or None,
              "rattle_peak_kib": compiler or None}
    if report["status"] == "UNKNOWN":
        return {**result, "reason": report["reason"]}
    expected = "PASS" if case == "approved" else "FAIL"
    if child.returncode != (0 if expected == "PASS" else 1) or report["status"] != expected:
        raise RuntimeError(f"Unexpected verdict for {case}")
    for key, path in zip(("current", "candidate", "operator"), paths):
        if report["input_sha256"][key] != sha256(path.read_bytes()).hexdigest():
            raise ValueError("input mismatch")
    term = Path(report["certificate"]).read_bytes()
    link = Path(report["binding"]).read_bytes()
    result.update(certificate_bytes=len(term), binding_bytes=len(link),
                  leaves=term.count(b"(cut ") + 3 if expected == "PASS" else 0)
    if expected == "FAIL":
        w = report["violations"]["isolation_violation"]
        if w["candidate"]["index"] != 46 or w["dport"] != 22:
            raise ValueError("unexpected witness")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", type=int, default=[128, 256, 512, 1024])
    parser.add_argument("--budget", type=int, default=5_000_000)
    args = parser.parse_args()
    if not Path("bazel-bin").is_symlink():
        parser.error("run scripts/verify.sh first")
    incomplete = False
    for size in args.sizes:
        for overlap in (False, True):
            with TemporaryDirectory(dir=".work") as tmp:
                docs = edge_in(size, overlap)
                for name, doc in docs.items():
                    (Path(tmp) / f"{name}.json").write_text(json.dumps(doc, indent=2) + "\n")
                for case in ("approved", "rejected"):
                    result = measure(Path(tmp), case, args.budget)
                    result.update(current=size, candidate=len(docs[case]), overlap=overlap)
                    print(json.dumps(result), flush=True)
                    incomplete |= result["status"] == "UNKNOWN"
    return 2 if incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
