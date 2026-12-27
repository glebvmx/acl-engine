# SPDX-License-Identifier: Apache-2.0
"""Negative controls for translation and the independent nftables decoder."""
import copy
import json
import unittest

from nft_policy import check, encode
from scale import edge_in


class Translation(unittest.TestCase):
    def test_supported(self):
        ping = dict(src="192.0.2.1/32", dst="192.0.2.5/24", protocol="icmp", action="permit")
        for rows in ([], [ping], edge_in()["approved"], edge_in(128, True)["rejected"]):
            self.assertEqual(check(rows, encode(rows)), [])
        for k in range(33):
            rows = [dict(ping, src=f"255.255.255.255/{k}")]
            check(rows, encode(rows))

    def test_mutation(self):
        rows = edge_in()["approved"][:2]
        obj = json.loads(encode(rows))
        # Each mutation changes one selected field or the order of two entries.
        def wrong_order(cmds):
            cmds[4], cmds[5] = cmds[5], cmds[4]

        def expressions(cmds):
            return cmds[4]["add"]["rule"]["expr"]

        for label, change in (
            ("order", wrong_order),
            ("address", lambda c: expressions(c)[0]["match"].update(right="198.51.100.41")),
            ("prefix", lambda c: c[5]["add"]["rule"]["expr"][0]["match"]["right"]["prefix"].update(len=1)),
            ("high", lambda c: expressions(c)[2]["match"].update(right={"range": [0, 65534]})),
            ("low", lambda c: expressions(c)[2]["match"].update(right={"range": [1, 65535]})),
            ("protocol", lambda c: expressions(c)[3]["match"]["left"]["payload"].update(protocol="udp")),
            ("verdict", lambda c: expressions(c).__setitem__(-1, {"drop": None})),
            ("fragment guard", lambda c: c[3]["add"]["rule"]["expr"][0]["match"].update(right=1)),
            ("chain", lambda c: c[2]["add"]["chain"].update(policy="accept")),
            ("state", lambda c: expressions(c).insert(0, {"ct": {"key": "state"}})),
            ("extra command", lambda c: c.append(c[1])),
            ("replacement", lambda c: c[0]["destroy"]["table"].update(name="other")),
        ):
            with self.subTest(label=label):
                changed = copy.deepcopy(obj)
                change(changed["nftables"])
                with self.assertRaises(ValueError):
                    check(rows, json.dumps(changed, separators=(",", ":"), sort_keys=True).encode() + b"\n")

    def test_reject_unsupported(self):
        row = edge_in()["current"][0]
        for key in ("nat", "fragment", "ct", "state", "route", "vlan", "icmp_type", "interface"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                encode([row, dict(row, **{key: False})])
        for bad in (dict(row, src="::1/128"), dict(row, protocol="gre"), dict(row, dport=[2, 1])):
            with self.assertRaises(ValueError):
                encode([row, bad])


if __name__ == "__main__":
    unittest.main()
