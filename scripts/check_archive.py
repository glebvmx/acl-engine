# SPDX-License-Identifier: Apache-2.0
"""Compare an already pinned library archive to its exact Git source tree."""
import argparse
import re
import subprocess
import tarfile
from pathlib import Path

FILES = ("BUILD.bazel", "LICENSE", "MODULE.bazel", "proofs/Indexed.antt",
         "proofs/Invariants.antt", "proofs/Lib.antt", "specs/Lib.antt", "src/lib.rt")


def git(*args):
    return subprocess.check_output(["git", *args])


def verify(archive, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected a full source commit")
    tree = git("ls-tree", "-r", "--name-only", revision, "--",
               "BUILD.bazel", "LICENSE", "MODULE.bazel", "src", "specs", "proofs")
    if tuple(tree.decode().splitlines()) != FILES:
        raise ValueError("unexpected package inputs")
    prefix = archive.name.removesuffix(".tar.gz")
    expected = {f"{prefix}/{name}": git("show", f"{revision}:{name}") for name in FILES}
    dirs = {prefix, *(f"{prefix}/{name}" for name in ("proofs", "src", "specs"))}
    with tarfile.open(archive, "r:gz") as package:
        if package.pax_headers.get("comment") != revision:
            raise ValueError("incorrect Git archive commit")
        for item in package:
            if item.isdir() and item.name in dirs:
                dirs.remove(item.name)
                continue
            data = expected.pop(item.name, None)
            if data is None or not item.isfile() or item.size != len(data):
                raise ValueError(f"unexpected entry {item.name!r}")
            if package.extractfile(item).read() != data:
                raise ValueError(f"changed file {item.name!r}")
    if expected or dirs:
        raise ValueError("incomplete package")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("revision")
    args = parser.parse_args()
    verify(args.archive, args.revision)
    print(f"Verified all {len(FILES)} package files against {args.revision}")
