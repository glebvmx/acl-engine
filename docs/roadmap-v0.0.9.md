# Engine 0.0.9 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.9.md) · [Previous checklist](roadmap-v0.0.8.md)

A tick records an implemented check. Each candidate needs its own C1 results. The core stays at 0.0.2.

- [x] **A1** Prove a group of 128 rules where a deny and a permit jointly hide 126 later rules.
- [x] **A2** Leave a quarter of the source space open. Check 126 pairs of witnesses and reject a false proof of full coverage.
- [x] **A3** Charge for prefix filtering, coverage trees and group verification. Withhold one unit and require UNKNOWN without partial rows.
- [x] **A4** Bind translation and forwarding choices to the original ordered targets. Reject synchronized omission, duplication, reordering and changes of kind.
- [x] **A5** Check both decisions and all three violation flags on the reported packet. Reject an omitted reason and an invented reason.
- [x] **A6** Refuse malformed proof and suite locks without blocking or truncating another file. Replace diagnostics atomically.
- [x] **B1** Compare every grouped label against the single-rule reference. Recheck complete groups and retain the 1,024-rule budget boundary.
- [x] **B2** Count one IPv4 packet that violates two obligations. Match both witnesses and the exact union across comparison, measurement and verification.
- [x] **B3** Reject malformed recovery records before submission, even with a matching digest. Exercise interrupted writes, recovery and rollback.
- [x] **B4** Replay a dual-stack failure with two reasons. Check the implicit denial and winning IPv6 permit and reject an incomplete report.
- [x] **B5** Preserve the final verdict while changing priority order, packet or query bytes. Require a proof rejection for each mutation.
- [x] **B6** Change the reported reason in each of six tracking views. Reject each proof and retain the isolated session checks.
- [x] **B7** Verify the binding on both legs of fixed translations and routed flows. Retain the 32-target and 128-route boundary cases.
- [x] **B8** Change each backend operand and the report during recheck. Exercise both outcomes and both comparison modes. Return UNKNOWN without a grant.
- [x] **C1** Require all named tests, offline proofs, Go, guest and namespace checks, independent review, main CI and monitoring on the same revision.
