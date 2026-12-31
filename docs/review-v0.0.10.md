# Engine 0.0.10 verification review

[Checklist](roadmap-v0.0.10.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.9.md)

The baseline is [Engine 0.0.9](https://github.com/glebvmx/rattle-acl-engine/tree/4a00acfd71df69b030c91a86aa314969a6aa2b18). The standalone core stays at 0.0.2. Both archived core versions retain their original bytes.

## Shadow analysis

**A1–A3, B1 · v0.4.0.** A [128-rule fixture](../control/shadow_tail_test.go) starts with an unconditional TCP deny. Subsequent rules split four independent axes into 65 × 65 × 65 × 63 cells. On the baseline, shadow analysis exhausted the default budget before it could report the 127 hidden rules. The complete diagnostic comparison still exhausts even the ten-million-unit maximum on this input.

The [shadow sweep](../control/diff.go) now stops collecting candidate cuts for one protocol when it reaches a rule covering that entire protocol. First-match order makes every later rule of that protocol unreachable. Earlier winners and rules of other protocols still count. The single-rule reference, full input binding and [group proof](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) retain every original position.

| Work on the pinned fixture | Units |
| --- | ---: |
| Sweep over three protocol cells | 419 |
| Check 128 prefixes | 8,256 |
| Bind the group | 128 |
| Total | 8,803 |

The test requires a complete scan and recheck at 8,803 and no rows at 8,802. A second case mixes a half-space, a protocol-wide match, two distinct UDP ports and ICMP. The optimized sweep must agree with the full comparison on every field except the number of cells. The prior [mixed 1,024-rule fixture](../control/shadow_grouping_test.go) retains its budget boundary. Multiple narrow rules can still cause expensive partitions.

## Binding the original inputs

On the baseline, changing the destination port in both normalized modules could leave their equality, verdict and trace intact. A coordinated change of the expected verdict and the agreement flags also passed. In route checks, removing a safe next hop or reordering an unused row in all projections escaped detection. These are mutations of generated proof text. The experiments did not demonstrate an unauthorized approval via the public API.

**A4, B4, B5 · v0.8.0 and v0.9.0.** The [execution binding](../control/execution.go) projects the query fields separately from the trace generator. [Negative checks](../control/source_binding_test.go) alter the port, IPv6 address, path, zones and expected verdict. The query must still match even for a chain that accepts every packet. The dual-stack replay tests and checks of priority, jumps and returns remain in the suite.

**A5, B6, B7 · v0.10.0 through v0.12.0.** The [routing model](../checks/proofs/Routing.antt) filters the declared outputs using the supplied active links. The binding compares the resulting lists in order for every source row, even one unused by the current flow. [Boundary tests](../control/route_origin_test.go) cover 32 forwarded choices and 128 routes. The suite also checks all six tracking views, translation and reply paths, tunnel withdrawal and established sessions in isolation. Collection of link state, JSON decoding, projection of raw documents and the completeness of the supplied inventory remain trusted.

## Verification files and recovery

**A6.** The [suite](../scripts/verify.sh) rejects links, FIFOs and directories at fixed output paths before writing them. In particular, two hard links to one file cannot stand in for independent before and after snapshots. The [proof writer](../control/checker.go) publishes a digest name by linking a fully written and closed temporary file. A conflict preserves the original bytes. The [publication tests](../control/proof_publish_test.go) cover cancellation, conflict and reuse. This assumes a trusted single-writer directory and support for hard links. Atomic visibility alone does not guarantee durability across power loss.

**B2 · v0.5.0.** [Overlapping obligations](../control/audit_test.go) still require two checked reasons for one packet and a union of one. On a copy of the baseline log, its checker accepted a duplicate traffic result, a result moved into the CLI package and one appended after the last summary. The [new parser tests](../scripts/check-results.sh) require rejection in all three cases and distinguish guest diagnostics from host results. Log structure and checksums cannot authenticate an untrusted runner.

**B3, B8 · v0.7.0 and v1.0.0.** The [example consumer](../control/consumer_test.go) preserves ambiguous journal entries following rename. A second temporary entry prevents submission and reload even if it contains an identical checkpoint. Guest tests keep the separate rules for a crash before directory sync. The suite checks single-writer operation, counter changes, rollback and five power cuts. The consumer remains responsible for durable storage, fencing and reconciliation in its own environment.

## Candidate verification

The first offline run on a shared host reached the 20-minute package timeout after 99 top-level tests. The harness now allows 40 minutes per package. The 90-second proof deadline, work budgets and required results are unchanged. An interrupted run cannot supply a complete verification receipt.

**C1.** The [required list](../scripts/required-tests.txt) retains all 318 previous names and adds 16. The portable workflow checks the archives, short tests and synthetic log mutations. The [full procedure](verification.md#verify-locally) additionally requires theorem checks, both complete Go package logs, isolated network traffic and guest recovery. Check the three manifests against the exact inputs, then associate independent review, the successful main workflow and monitoring with the same commit.

All nine bounded milestones remain **Checked within limits**. These checks preserve the existing packet model and deployment boundary.
