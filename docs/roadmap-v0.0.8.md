# Engine 0.0.8 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.8.md) · [Previous checklist](roadmap-v0.0.7.md)

A tick records an implemented check. Each candidate needs its own C1 results. The core stays at 0.0.2.

- [x] **A1** Prove all 128 disjoint rules with unequal prefix lengths in one group. Recheck every NONE row.
- [x] **A2** Prove 64 nested pairs in one group. Check a live packet and a blocked packet when the lower corner is blocked.
- [x] **A3** Preserve the original work boundary. Accept 30,439 units and return UNKNOWN without rows at 30,438.
- [x] **A4** Prove route optimality against the original normalized list. Reject omissions from both ranked copies on either leg.
- [x] **A5** Recheck exact and counter backend decisions from independent inputs in Go and the CLI. Never return a grant.
- [x] **A6** Reject stale model identities before proof work and compare the complete regenerated report afterwards.
- [x] **B1** Compare shadow results with the reference at 128, 131 and 1,024 rules. Record work, limits and reasons for UNKNOWN.
- [x] **B2** Cross-check measurements and decisions where exceptions, required access and prohibitions overlap. Detect changed inputs and evidence.
- [x] **B3** Recheck historical evidence after a lost response, restart and rollback. Keep consumed grants spent.
- [x] **B4** Check IPv6 boundaries, absent and other interfaces, negative selectors, zone changes and interface renames on identical packets.
- [x] **B5** Check hook priorities, jump, goto and return. Reject a changed trace even when the final verdict agrees.
- [x] **B6** Compare established TCP traffic and fresh connections with the tracking model across replacement and rollback in isolation.
- [x] **B7** Check both directions for 32 translations and 128 routes. Exercise tunnel loss, generation changes and asymmetric paths.
- [x] **B8** Recheck both verdicts and comparison modes in isolated traffic tests. Reject changed generations, namespaces, listings, counters and proofs.
- [x] **C1** Require all named tests, offline proofs, Go, guest and namespace checks, independent review, main CI and monitoring on the same revision.
