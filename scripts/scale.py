# SPDX-License-Identifier: Apache-2.0
"""Reproducible EDGE-IN policies with distinct live service rules."""
import argparse
import json
from pathlib import Path

from acl_diff import MAX_RULES


def edge_in(size=128, overlap=False):
    if not 46 <= size <= MAX_RULES:
        raise ValueError("expected 46..1024 current rules")

    def allow(src, dst, protocol, lo, hi):
        return dict(action="permit", protocol=protocol, src=src, dst=dst,
                    sport=[0, 65535], dport=[lo, hi])

    management = allow("198.51.100.40/32", "10.0.0.5/32", "tcp", 22, 22)
    guest = dict(management, src="192.168.50.17/32")
    https = allow("198.51.100.0/24", "192.0.2.10/32", "tcp", 443, 443)
    dns = allow("203.0.113.0/24", "192.0.2.53/32", "udp", 53, 53)
    # Descending lower endpoints keep each service reachable in both families.
    services = [allow("0.0.0.0/0", "192.0.2.80/32", "udp", port,
                      9998 + size if overlap else port)
                for port in range(9998 + size, 9999, -1)]
    current = [management, *services]
    # Keep the largest candidate within the per-ACL limit by retiring three services.
    approved = current[:46] + [dict(guest, action="deny")] + current[46:MAX_RULES - 3] + [https, dns]
    rejected = [*approved[:46], guest, *approved[47:]]
    # Even an explicit exception cannot override isolation.
    operator = dict(management=[management], exceptions=[guest, https, dns], forbidden=[guest])
    return dict(current=current, approved=approved, rejected=rejected, operator=operator)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--size", type=int, default=128)
    parser.add_argument("--overlap", action="store_true")
    args = parser.parse_args()
    docs = edge_in(args.size, args.overlap)
    args.directory.mkdir(parents=True, exist_ok=False)
    for name, doc in docs.items():
        (args.directory / f"{name}.json").write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
