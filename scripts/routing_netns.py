# SPDX-License-Identifier: Apache-2.0
"""Compare the model to Linux forwarding lookups with two actual IPIP devices."""
import json
from pathlib import Path
import sys

from execution_netns import router, run
from routing import parse, resolve, audit


def check(parent):
    with router(parent):
        run("ip", "route", "add", "default", "via", "198.51.100.2", "metric", "1")
        for index in (0, 1):
            name = f"tun{index}"
            run("ip", "link", "add", name, "type", "ipip", "local", "198.51.100.1",
                "remote", f"198.51.100.{index+2}")
            run("ip", "link", "set", name, "up")
            run("ip", "route", "add", "203.0.113.0/24", "dev", name, "metric", str((index+1)*10))
        for name, remove in (("primary", None), ("backup", "tun0"), ("fallback", "tun1")):
            if remove:
                run("ip", "link", "delete", remove)
            raw = {k: Path("examples", v+".json").read_bytes() for k, v in
                   (("current", "current"), ("candidate", "route-candidate"), ("operator", "route-operator"),
                    ("routes", "route-"+name), ("query", "query-"+name))}
            inv, groups, table, flow = parse(raw)
            selection, skipped = resolve(table, flow)
            ingress = inv.names[flow.i-2]
            output = inv.names[selection.outputs[0]-2]
            result = json.loads(run("ip", "-j", "route", "get", "203.0.113.20",
                                    "from", "192.0.2.2", "iif", ingress))
            _, bad = audit(inv, groups, flow, selection)
            if (len(result) != 1 or result[0]["dev"] != output
                    or ("isolation_violation" in bad) != (output == "wan0")):
                raise RuntimeError(f"route or isolation mismatch {name} {result} {bad}")
            print(f"{name} selected {output} after skipping {skipped}, violations={list(bad)}")


if __name__ == "__main__":
    check(sys.argv[1])
