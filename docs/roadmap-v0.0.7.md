# Engine 0.0.7 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.7.md) · [Previous checklist](roadmap-v0.0.6.md)

A tick records an implemented check. Verify the results for each candidate using C1. The core stays at 0.0.2.

- [x] **A1** Prove FULL from an earlier match that contains the target. Include denies, transport boundaries and ICMP.
- [x] **A2** Check mixed 128 and 131 rule lists, including prefix unions. Preserve the shared work and time limits and recheck every position.
- [x] **A3** Bind checked reports to the core specification, including rejections, single rules and empty lists.
- [x] **A4** Reject changed or missing specification identities on recheck. Detect drift during proof checking.
- [x] **A5** Identify rejected live attempts by generation, comparison mode and model inputs. Include the namespace for counter comparisons.
- [x] **A6** Distinguish backend failures from inconclusive checks. Keep rejections free of approvals and transactions.
- [x] **B1** Cross-check shadow labels and packet witnesses against the ordered rules. Reject forged labels and incomplete lists.
- [x] **B2** Recheck IPv4 measurements and decisions with the same protected inputs and specification.
- [x] **B3** Check profile decisions on both verdicts and replay a rejection against the original constraints.
- [x] **B4** Recheck execution traces and stateful observations, including changed evidence.
- [x] **B5** Recheck translation choices, restored replies and bounded forwarding reports.
- [x] **B6** Recheck route decisions with pinned generations and compare namespace lookups.
- [x] **B7** Verify checkpoint recovery, readback and service reachability in isolation.
- [x] **B8** Verify both live comparison modes, rollback and counter checks without installing policy on the host.
- [x] **C1** Require the named tests, offline proofs, Go suite, guest and namespace checks, independent review, main CI and monitoring on the same revision.
