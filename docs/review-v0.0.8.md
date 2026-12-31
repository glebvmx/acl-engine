# Engine 0.0.8 verification review

[Checklist](roadmap-v0.0.8.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.7.md)

The baseline is [Engine 0.0.7](https://github.com/glebvmx/rattle-acl-engine/tree/7ebba7cf433f55ce61e37b8a77baf37819ef76fc). The standalone core and its archives stay at 0.0.2. The engine changes proof inputs. Regenerate reports from their original operands before comparing results across versions.

## Shadow lists

**A1, A2, A3 and B1.** On the baseline, two 128-rule [fixtures](../control/shadow_grouping_test.go) each required 127 individual proofs after the sweep. Both attempts reached the 90-second limit and returned UNKNOWN without rows. In the first fixture the shorter prefix is disjoint from all the host routes. In the second, 64 denies cover the lower halves of 64 permits. Using only the first address of each permit misses every live witness.

[Shadow.antt](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) checks disjoint prefixes at the shorter length. The [generator](../control/shadow_batch.go) can use a winning cell from the diagnostic sweep to propose a live packet. It checks membership and precedence before emitting a claim. AnTT independently checks the labels and witnesses against the original ordered rules. The two fixtures now use one group each, with 128 NONE rows or 64 NONE and 64 PARTIAL rows respectively.

| Fixture | Sweep | Labels | Group | Total work units |
| --- | ---: | ---: | ---: | ---: |
| unequal-128 | 21,033 | 8,256 | 128 | 29,417 |
| lower-128 | 21,538 | 16,512 | 128 | 38,178 |
| mixed-128 | 22,178 | 10,336 | 128 | 32,642 |
| mixed-131 | 23,110 | 10,726 | 131 | 33,967 |
| mixed-1024 | 1,099,170 | 526,880 | 1,024 | 1,627,074 |

The mixed fixtures include all three labels. The tests compare each generated row to the individual partition search. At 1,024 rules, the sweep alone exceeds the default 1,000,000 units. The default call must return UNKNOWN with no partial list. The complete suite checks and rechecks all 1,024 positions with AnTT at exactly 1,627,074 units. It also requires UNKNOWN at 1,627,073 units. Users must explicitly raise the budget for this fixture. Other 1,024-rule policies can require different amounts of work. The [earlier containment fixture](../control/shadow_batch_test.go) still requires exactly 30,439 units. One less returns UNKNOWN. A union of earlier rules can still require an individual proof. The work and wall-clock limits apply to the whole scan.

## Route selection

**A4 and B7.** A source-position check can identify a real row even when a sorting error has removed a better row. On 0.0.7 three controlled substitutions passed the proof checker for IPv4 routing, forward traffic and replies. Each kept the original table fixed and changed both ranked copies consistently. This tests the strength of the proof obligation. The normal Go lookup selected the correct route in those fixtures.

[Routing.antt](../checks/proofs/Routing.antt) now checks every eligible competitor in the normalized source list. [Forwarding.antt](../checks/proofs/Forwarding.antt) applies that check to both legs of every declared allocation. [Negative proofs](../control/route_origin_test.go) cover IPv4, IPv6 and both forwarding directions. A separate case combines 32 destination ports on one IPv4 address and 128 routes. Another withdraws a tunnel, changes generation and requires an updated output while preserving the asymmetric reply path. The caller supplies a complete authenticated snapshot. Go still parses it and determines link availability.

## Reproducing a decision

**A5, A6, B2, B3 and B8.** [RecheckLive](backend.md#recheck-a-backend-report) reproduces approvals and rejections for the exact and counter modes. The caller supplies the trusted generation, comparison mode and original input files. Counter growth is acceptable only at consumption. The verifier compares model identities before proof work and compares the entire regenerated report before returning its status. An empty shadows report has only the specification pin and no proof rows.

[Conflicting obligations](../control/audit_test.go) place the same packet in all three operator sets. Permitting it violates isolation. Denying it loses management access. The exception only removes the expansion violation. The measurements and rejection witness must agree. Changing any input bytes, witness or proof identifier invalidates the comparison.

[Recovery](../control/live_test.go) retains the original and refreshed listings separately. The reader repeats the historical decision after a lost acknowledgement and process restart. After rollback the report is still reproducible and the spent approval stays spent. [Traffic tests](../control/live006_test.go) exercise both modes and verdicts with isolated replacement and rollback. [Mutation tests](../control/live_recheck_test.go) change inputs, generation, namespace, proof, transaction or witness. A successful recheck neither authorizes another write nor authenticates the origin of the report.

## Nine bounded milestones

| Milestone | Additional check | Remaining boundary |
| --- | --- | --- |
| v0.4.0 | Mixed-prefix groups and per-rule comparison | Work, proof size and time limits |
| v0.5.0 | Conflicting operator sets at the last IPv4 address and port | Stateless headers in the declared policy |
| v0.7.0 | Recovery reader repeats the historical approval | Caller owns fencing and durable state |
| v0.8.0 | [IPv6 endpoint, negation, rename and zone change](../control/profile_context_test.go) | Supplied interface dictionary |
| v0.9.0 | [Same-verdict trace substitution at extreme priorities](../control/execution_context_test.go) | Finite chains and one supplied query |
| v0.10.0 | [TCP connection continuity and fresh handshakes](tracking.md) | Linux supplies state and direction |
| v0.11.0 | Both legs for every declared mapping | Fixed finite IPv4 translations |
| v0.12.0 | Source-order optimality and tunnel withdrawal | One supplied table generation |
| v1.0.0 | Backend report checks for both comparison modes | One supported IPv4 input profile |

## Candidate verification

**C1.** Run [offline proofs, Go and the complete isolated suite](verification.md#verify-locally) using the pinned toolchain. Require the [278 named results](../scripts/required-tests.txt) including all 257 previous names, 108 top-level tests in total and both package summaries. Check the three manifests, negative proofs, five guest power-cut points, TCP and UDP observations, and the local verifier. Record independent review, successful [portable CI](../.github/workflows/ci.yml) on main and the monitoring result for that exact revision. The checklist records the implemented checks. Each run needs separate evidence.
