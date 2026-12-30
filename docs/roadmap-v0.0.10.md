# Engine 0.0.10 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.10.md) · [Previous checklist](roadmap-v0.0.9.md)

A tick records an implemented check. Each candidate needs its own C1 results. The core stays at 0.0.2.

- [x] **A1** Stop splitting a protocol after an unconditional match in the shadow sweep. Prove all 128 original positions against the unmodified ACL.
- [x] **A2** Keep narrower rules, port gaps and other protocols visible. Compare the resulting winners, volumes and witnesses with a full sweep.
- [x] **A3** Pin the exact work boundary for the 128-rule tail. Withhold one unit and require UNKNOWN with no partial results.
- [x] **A4** Check the execution packet and expected verdict against a second reading of the query. Reject coordinated changes even when the trace agrees.
- [x] **A5** Reconstruct all active next hops from the declared links in AnTT. Check every original row in routing and forwarding.
- [x] **A6** Reject aliased and special suite outputs before use. Publish complete proof files without replacing conflicting evidence.
- [x] **B1** Check the optimized shadow labels against individual proofs. Preserve the full comparison budget and the mixed 1,024-rule boundary.
- [x] **B2** Cross-check the union of overlapping violations. Reject a result from the wrong package, a duplicate or a result after both summaries.
- [x] **B3** Refuse ambiguous recovery after rename. Preserve both records and require zero submissions for duplicate, dangling and FIFO entries.
- [x] **B4** Bind IPv6 packet fields, path and zones while preserving replay and the original dual-stack selector checks.
- [x] **B5** Mutate the expected verdict and both agreement flags. Keep the actual verdict and events unchanged and require proof rejection.
- [x] **B6** Retain all six checked tracking views and compare established and fresh traffic through replacement and rollback in isolation.
- [x] **B7** Reject omitted or reordered next hops, including unused rows. Exercise 32 forwarded choices, 128 routes and link withdrawal.
- [x] **B8** Check live approval and counter drift, one writer, restart and five guest power cuts. Keep backend rechecks free of grants.
- [x] **C1** Require all named results, offline proofs, Go, guest and namespace checks, independent review, main CI and monitoring on the same revision.
