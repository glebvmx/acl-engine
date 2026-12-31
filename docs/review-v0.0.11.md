# Engine 0.0.11 verification review

[Checklist](roadmap-v0.0.11.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.10.md)

The baseline is [Engine 0.0.10](https://github.com/glebvmx/rattle-acl-engine/tree/49d58f4cb5402240ac9347c21934ca86076e1d68). The separate library stays at 0.0.2. Both archived core versions retain their original bytes.

## Port coverage

**A1–A3, B1 · v0.4.0.** The [128-rule case](../control/shadow_cover_test.go) denies TCP destination ports 0–32767 and permits 32768–65535. The remaining 126 rules can never win. Their cuts would give a full TCP partition of 65 × 65 × 65 × 62 cells. The baseline exhausted its default shadow budget. Full diagnostic comparison still exhausts the ten-million-unit maximum.

The [shadow sweep](../control/diff.go) checks two consecutive rules of the same protocol. Each must span both entire address spaces and the other port dimension. When their half-open ranges meet and span the full port domain, every packet of that protocol has a winner at or before the pair. Removing later cuts cannot change this winner. Rules for other protocols remain visible. The optimization leaves the ACL intact for [proof generation](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt).

| Work on this input | Units |
| --- | ---: |
| Sweep over four cells across TCP, UDP and ICMP | 430 |
| Check the 128 original prefixes | 8,256 |
| Bind the group | 128 |
| Total | 8,814 |

Each position must agree with the single-rule reference. The test requires a checked scan and replay at 8,814 units. At 8,813 the scan returns UNKNOWN with no partial list. A separate case reverses the order of source port ranges and interleaves UDP. Leaving port 32767 open makes a later TCP rule partially reachable. Restricting the destination address or the other port also prevents the shortcut. The tests compare winners, volumes and witnesses with the full sweep. The prior [mixed 1,024-rule boundary](../control/shadow_grouping_test.go) remains in force. Arbitrary unions can still exhaust the budget.

## Routing and forwarding

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** With the [new tests](../control/flow_source_test.go) over the baseline, six altered proof inputs still checked. Three changed the ingress, source port or IPv6 destination in both normalized modules without changing a routing decision. Three withdrew a link used only for ingress from the generated link inventory. These experiments mutate generated terms directly. They establish a gap in proof coverage. They do not demonstrate an unauthorized transaction through the public API.

The [routing binding](../control/routing.go) reads the validated query separately from the packet constructor. AnTT checks the normalized fields against this projection, including a rejected IPv6 witness. [Forwarding](../checks/proofs/Forwarding.antt) checks active ingress on both legs of every choice, including a second asymmetric reply when the policy fails. Local output zero remains valid for delivery only.

The suite retains dual-stack selector and replay checks, hook execution and verdict mutations, six tracking views, ordered translation choices, 32 forwarding choices, 128 routes, link withdrawal and isolated fresh and established traffic. Query decoding, projection, link collection, completeness and freshness remain trusted.

## Evidence and approvals

**A6, B3, B8 · v0.7.0 and v1.0.0.** The baseline reused an existing proof with a second hard link and followed a redirected workspace when checking saved evidence. A private copy of an otherwise valid certificate with a second name also passed consumption in both exact and counter modes. The bytes still matched the digest. The tests inspect returned batches without applying them.

The [proof writer](../control/checker.go) and [consumer](../control/backend.go) now check the workspace and require owned, single-link regular files. The [tests](../control/evidence_test.go) confirm that removing the alias restores ordinary reuse without replacing the original file. A failed consumption returns no batch and spends the approval. The [recovery suite](backend.md#recovery-tests) still checks one writer, interrupted transactions and five guest power cuts. A trusted directory, exclusive writer, durable recovery and live reconciliation remain deployment responsibilities.

## Verification log

**B2 · v0.5.0.** On a copy of the previous complete log, deleting or duplicating the start line for the traffic test left its PASS intact and the baseline accepted both logs. The [checker](../scripts/check-results.awk) now requires a unique earlier host RUN in the owning package for each required result. The [synthetic tests](../scripts/check-results.sh) also cover late and indented starts for both packages. The [violation tests](../control/audit_test.go) retain separate reasons and an exact union for overlapping obligations. A structurally complete log still depends on a trusted runner.

**C1.** The [required list](../scripts/required-tests.txt) retains all 334 earlier results and adds 16. It contains 128 top-level tests. Portable CI checks both archives, short tests and synthetic logs. The [full procedure](verification.md#verify-locally) requires offline proofs, both complete runs, guest recovery, isolated network traffic and three matching manifests. Independent review, the main workflow and monitoring must refer to the same revision.

All nine bounded milestones remain **Checked within limits**. The packet model and deployment authority are unchanged.
