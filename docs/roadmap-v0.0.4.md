# rattle_net_acl v0.0.4 roadmap

[Review and reproduction](review-v0.0.4.md) · [Milestones](../ROADMAP.md) · [Previous review](review-v0.0.3.md) · [Live contract](backend.md)

This cycle addresses the follow-up audit of [56bdb1d](https://github.com/glebvmx/rattle-acl-engine/commit/56bdb1d7c2d86b43fa3fd928c47fa28073c616d6). The standalone library stays at 0.0.2. These checks concern the optional verifier, tooling and readiness for an external gateway. A checked input model alone cannot authorize a gateway configuration change.

## A · Integrity of Go results

- [x] **A1** Freeze the proposed ACL before validation. A change during the final file checks must never change the returned recommendation.
- [x] **A2** Bind the compiler identity to an absolute toolchain root. Reject a relative root for both live modes, including on consumption.
- [x] **A3** Give each execution report its own hook path. Editing one result must leave the next path, trace and verdict unchanged.

## B · Evidence completeness

- [x] **B1** Require the original 55 top-level results, seven network scenarios, 22 counter checks, five replay checks and the new regressions.
- [x] **B2** Independently remove each required PASS from an otherwise valid log. Require rejection even with a regenerated manifest.
- [x] **B3** Reject skips, failures and stale evidence. Bind completion to the tested revision, proof artifacts and published revision.

## C · Gateway readiness in isolation

- [x] **C1** Exercise strict narrowing, authorized expansion, equivalent splits and forbidden expansion on a closed IPv4 input profile.
- [x] **C2** Check required SSH input, exception versus isolation and first-match reordering with a concrete winning index.
- [x] **C3** Reject changes to table identity, address family, default action, hook and priority. No unsupported snapshot may yield a batch.

## D · Operator and integration guidance

- [x] **D1** Align the test instructions with the runner and distinguish the historical counter and removal observations from current results.
- [x] **D2** Describe the independent operator policy, rule mapping, exclusive writer and reverse management path needed for a gateway.
- [x] **D3** Specify preflight, protected commit, readback, confirmation and recovery boundaries. List outstanding platform checks separately.

## E · Acceptance

- [x] **E1** Run the offline, Go and network suites with no interpreter dependency. Verify both archived consumers and all negative controls.
- [x] **E2** Recheck the three open audit criteria, input and proof manifests, cross-language fixtures, 32 measurement rows and local documentation links.
- [x] **E3** Review the code independently, resolve findings and publish the review with its scope and reproduction procedure. Repeat the full network check on the final tree.
