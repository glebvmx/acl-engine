# Engine 0.0.9 verification review

[Checklist](roadmap-v0.0.9.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.8.md)

The comparison starts at [Engine 0.0.8](https://github.com/glebvmx/rattle-acl-engine/tree/31e8a2d9e6ed8fdaa01dab68e9ebd2d61c9da8f7). The standalone core and its two archived releases are unchanged. Engine reports describe a particular input and proof revision. [Regenerate affected reports](go.md#verification-reports) when upgrading.

## Shadow lists

**A1–A3 and B1 · v0.4.0.** In the [covered fixture](../control/shadow_grouping_test.go), a deny and a permit split all IPv4 sources into two halves. Each subsequent TCP rule selects one destination port. On 0.0.8 the sweep found all 126 hidden rules, but each required its own certificate. Two runs on the same input reached the 90-second deadline with no report.

The [generator](../control/shadow_batch.go) now puts the three coverage trees for a jointly hidden rule into the group. [Shadow.antt](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) reconstructs the relevant prefix. For a packet matching the target, removing disjoint rules preserves whether an earlier match exists. The proof then uses [coverage](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Coverage.antt) to establish containment in that union. Both actions count as prior matches.

| Pinned input | Sweep | Labels and trees | Group | Exact budget | Result for the last 126 rules |
| --- | ---: | ---: | ---: | ---: | --- |
| covered-128 | 34,838 | 52,545 | 128 | 87,511 | FULL |
| gap-128 | 51,858 | 24,636 | 128 | 76,622 | PARTIAL |

Replacing the second half with `128.0.0.0/2` leaves `192.0.0.0/2` uncovered. Both cases compare each row with the single-position generator, check one group, regenerate the report and refuse a budget one unit short. The negative proofs substitute a trivial tree and a tree for the wrong prefix. The 1,024-rule mixed fixture still needs 1,099,170 units for the initial sweep alone. The default budget is 1,000,000. Expensive partitions, proof size and the shared deadline still limit completion.

## Input binding and rejection reports

Two controlled mutations exposed gaps on the baseline. Changing the normalized lists together preserved equality between the two copies. Removing a second true reason from both proof documents still left a valid rejection. These tests changed generated proof text. Neither experiment demonstrated an unauthorized approval through the public API.

| Check | Evidence and scope |
| --- | --- |
| A4, B7 · v0.11.0 and v0.12.0 | [Choice binding](../control/choice_binding_test.go) compares the complete normalized sequence with a second projection of the source rows. Omission, duplication, swapping and replacing SNAT with masquerade must fail even with matching copies. The [boundary tests](../control/network_limits_test.go) cover 128 translation choices and 32 forwarding choices. The [routing tests](../control/route_origin_test.go) check both legs against tables of up to 128 routes. The supplied inventory, JSON projection and link state remain trusted. |
| B2 · v0.5.0 | [Conflicting obligations](../control/audit_test.go) place a single IPv4 packet in two violation sets. Both diagnostic witnesses must match the checked rejection. Each set counts one and the union counts one. Measurements confer no permission to install a policy. |
| A5, B4 · v0.8.0 | [Audit flags](../control/audit_flags_test.go) check the two decisions and all three flags, including false ones, at the returned IPv6 packet. A missing reason fails replay. This establishes every reason at that packet only. |
| B5 · v0.9.0 | [Hook binding](../control/hook_binding_test.go) preserves an accept verdict while breaking priority order, changing the bound port or substituting another input digest. The execution model assumes a normalized finite program and a supplied query. |
| B6 · v0.10.0 | [Six tracking views](../control/network_limits_test.go) reject a changed reason in the binding. Isolated session checks cover selected TCP, UDP and related traffic. They cannot predict future connection state. |

## Local execution and recovery

**A6.** Opening a FIFO for writing can block before a nonblocking file lock is attempted. [Workspace tests](../control/workspace_test.go) cover contention, links, special files and atomic diagnostic replacement. The [suite](../scripts/verify.sh) checks its own locks before opening them and compares the opened file with the path. These checks assume a trusted directory under a single writer.

**B3 · v0.7.0.** The [example consumer](../control/consumer_test.go) checks the serialized checkpoint and the embedded byte digests before calling its submission callback. The journal tests include a correctly pinned empty object, missing and duplicate fields, inconsistent data, links and a FIFO. Interrupted writes, restart and rollback are tested in isolation. Durable storage, fencing and exclusive ownership remain the caller's responsibility.

**B8 · v1.0.0.** [Backend recheck](../control/cmd/acl/backend_recheck_test.go) changes each of four inputs and the report during proof work across both comparison modes and both outcomes. Each drift case must return only UNKNOWN and a reason. The matrix samples combinations. A matching saved report cannot issue a new grant.

## Candidate verification

**C1.** The [result list](../scripts/required-tests.txt) retains 278 earlier names and adds 40. Run the [offline, Go and isolated checks](verification.md#verify-locally) against the same inputs. Require the full manifest, proof hashes, both package summaries and every named result. The portable workflow checks the archives, short Go suite and result parser. Guest power cuts, network traffic and local theorem checks require the full environment. Independent review, main CI and monitoring must refer to the same commit.

The nine milestones remain **Checked within limits**. The evidence covers the stated model, fixtures and budgets. Deployment in another environment requires its own checks.
