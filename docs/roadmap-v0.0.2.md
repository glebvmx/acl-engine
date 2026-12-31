# rattle_net_acl v0.0.2 roadmap

[Review of v0.0.1](review-v0.0.1.md) · [Milestone history](../ROADMAP.md) · [Public API](library.md#api)

**Published** · [v0.0.2](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.2) · [External import and release verification](#release-evidence)

The standalone IPv4 package retains the Rattle API, Bazel target and sole module dependency. It needs no operating system adapter, control service or agent. The [evidence review](review-v0.0.2.md) separates the installed API from the optional tools and lists remaining work.

## Release checklist

The source checks in A and B preceded packaging. B4 used the archive pinned in C1, and C3 checked the published bytes. The previous archive and digest remain available.

### A · P0 · Bound the public AnTT model

Addresses [R1](review-v0.0.1.md#r1-the-standalone-model-accepts-values-wider-than-the-api).

- [x] **A1** Export a bounded packet and rule domain from [the package specification](../specs/Lib.antt). Cover both addresses, packet ports, all four rule endpoints, protocol, prefixes, interval ordering and ICMP normalization. Apply it to every rule in a policy. Document any helper that assumes already bounded inputs.
- [x] **A2** Provide a checked AnTT entry point for classification and audit. A value outside the domain must produce an invalid result or require an uninhabitable domain proof. Prove agreement with the existing semantics on representable inputs, including invalid policies. Connect the typed Rattle projections and the repository's [IPv4 coverage domain](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Coverage.antt) to the packaged definitions without importing repository tools into the library.
- [x] **A3** Machine-check valid minima and maxima, then change one field at a time. Reject address `2^32`, port `65536`, prefix `33`, reversed ranges, unsupported protocol and noncanonical ICMP fields. Use the R1 example as a regression. A deliberately false acceptance claim must fail at its intended goal. Recheck linear, prepared and indexed equivalence.

### B · P0 · Exercise the installed library

Addresses [R2](review-v0.0.1.md#r2-the-external-consumer-loses-part-of-the-decision). Extend the [external client](../wire/src/main.rt) and [existing consumer check](../scripts/check_library.sh). Keep the v0.0.1 smoke test available for compatibility.

- [x] **B1** Compare `valid`, `permit` and the exact optional zero-based index from linear, prepared and indexed classifiers. Include explicit deny at index 0, permit after a skipped rule, two overlapping matches in both orders, empty policy, implicit deny, and a malformed rule after a winning permit. A deliberately suffix-relative index must fail.
- [x] **B2** Exercise TCP, UDP and ICMP, source and destination /0 and /32, ports 0 and 65535, invalid packets, and index hits and misses. Include the /33 hint with offset 1 and a UDP packet won by rule 0. The miss must retain the original winner.
- [x] **B3** Call `audit_packet` externally. Check both decisions and every flag for strict non-expansion, an authorized exception, missing management, forbidden access even with an exception and a clean change. Invalidate each of the five ACLs in turn. Require `valid = false` even when all three violation flags are clear.
- [x] **B4** Run the same checks in an independent Bazel module against a source checkout and the pinned candidate archive. Require checked verdicts and identical expected results. Demonstrate an import using only the public target and Rattle. Document how to distinguish invalid input, implicit deny, explicit deny and a packet witness.

### C · P1 · Verify and publish one immutable package

- [x] **C1** Confirm the version is unused, set the manifest and record the candidate source commit and changed library inputs before packaging. Compare the archive member list and file contents to that commit. Include only module metadata, license, implementation, specifications and proofs. Reject missing, extra or changed files. Record the archive SHA-256 once and reuse those bytes.
- [x] **C2** Update the install snippet, checksums and release notes against the pin. Run [`scripts/verify.sh --netns`](../scripts/verify.sh) on the release tree with the pinned toolchain. Require the negative proofs, both consumers, tested proof and input digests, checked 128/131-rule PASS and FAIL, budget UNKNOWN, Go tests, isolated readback and rollback. Preserve the full run evidence against the tested tree. Reject a tampered archive before compilation.
- [x] **C3** Verify the published tag, downloaded bytes and clean external import against that pin. Preserve the installation path for v0.0.1.

## Release evidence

- A1–A3 · [Bounded model](../specs/Lib.antt), [typed contracts](../src/lib.rt), [input regressions](../checks/proofs/Domain.antt) and [negative proof](../scripts/verify.sh).
- B1–B4 · [External client](../wire/src/main.rt) and [consumer builds](../scripts/check_library.sh) for the checkout and both pinned archives.
- C1–C2 · [Source commit](https://github.com/glebvmx/rattle-acl-engine/commit/3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d), [package verification](../control/archive_test.go), [checksum and reproduction steps](release-v0.0.2.md).
- C3 · [Released tree](https://github.com/glebvmx/rattle-acl-engine/tree/8571cbb0d3f9254f6b9aed574e92b6fe5546c5b0) and [tagged archive](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.2/dist/rattle_net_acl-0.0.2.tar.gz). The downloaded archive matched the pin. A fresh external Bazel module checked its bounded AnTT goals and executable verdict and returned 70. The [0.0.1 install instructions](library.md#install-version-001) remain available.

## Separate repository work

The [v0.0.2 audit](review-v0.0.2.md#findings) tracks these follow-ups after the Go migration. R3 now has a diagnostic-only CLI result and a typed approval path. R4 has single consumption, drift tests and a [continuous writer test](backend.md#contract-for-an-external-writer). At that point R5 still lacked counter comparison and batch removal checks. See the [v0.0.3 results](review-v0.0.3.md) and [follow-up checks](roadmap-v0.0.4.md) for their current scope. The later integrity check also requires the bytes returned by `Recommend` to match the checked proposal after the final file reads.

These follow-ups are outside the patch release criteria. They can proceed independently of the package. Keep the same rejection behavior for unsupported inputs, exhausted budgets and unverifiable results.

| Priority | Finding and proposed work | Completion check |
| --- | --- | --- |
| P1 | [R3](review-v0.0.1.md#r3-a-diagnostic-pass-can-coincide-with-an-unproved-change) Distinguish diagnostic output from certified evidence in the tool interface. | Replay the empty-policy budget-27 example. Diagnostic PASS, checked UNKNOWN, malformed output and an isolated clean packet must each yield no transaction. A certified PASS still requires the correct input binding. |
| P1 | [R4](review-v0.0.1.md#r4-the-optional-go-and-backend-approvals-have-different-guarantees) Offer an explicit Go path for the generation-bound backend while preserving the legacy API. | Bind the complete running listing and the three files. Reject stale generation, altered evidence, FAIL and UNKNOWN. Only one concurrent consumer can obtain a batch. A failed attempt consumes the grant. Exercise readback and rollback under one writer. |
| P1 | [R5](review-v0.0.1.md#r5-ordinary-traffic-can-invalidate-an-approval) Evaluate a versioned snapshot comparison for active counters. | Keep the raw digest for audit. Ignore only validated packet and byte totals. Under live traffic, unchanged rules and generation must succeed once. Reject malformed counters, changed handles, rule order, predicates, verdicts, table structure or generation. Retain strict byte comparison until these cases pass. |
| P2 | Extend single-rule shadow analysis to an explicitly proposed removal set. | Check access equivalence on the final policy as a whole, report any index remapping and return a witness or UNKNOWN when removal cannot be justified. Never delete from diagnostic counts alone. |

Application-specific policy ownership, feedback to a proposing agent and production rollout remain with consumers. Extended packet and network models retain their own [verification boundaries](../ROADMAP.md#current-milestones).
