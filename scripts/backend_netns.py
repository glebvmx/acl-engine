# SPDX-License-Identifier: Apache-2.0
"""A disposable Linux target. The compiler and approval stay outside this namespace."""
import json
import subprocess
import sys

from netns import check_fresh, run


def listing():
    return run("nft", "-nj", "list", "ruleset").strip()


if __name__ == "__main__":
    check_fresh(sys.argv[1])
    for line in sys.stdin:
        request = json.loads(line)
        if request["op"] == "apply":
            result = subprocess.run(["nft", "-j", "-f", "-"], input=request["batch"], text=True,
                                    capture_output=True, timeout=5)
            ok = result.returncode == 0
        elif request["op"] == "read":
            ok = True
        else:
            raise RuntimeError("unknown fixture command")
        print(json.dumps({"ok": ok, "live": listing()}), flush=True)
