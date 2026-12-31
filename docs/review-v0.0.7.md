# Engine 0.0.7 verification review

[Checklist](roadmap-v0.0.7.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.6.md)

Three additional checks on [0.0.6](https://github.com/glebvmx/rattle-acl-engine/tree/aabef276448ae0ff26d8f80bc003d6c6c0b7be77) exposed a slow shadow scan, inconsistent identification of the shared specification and indistinguishable backend rejections. These checks extend the earlier fixtures. The eight-file core remains at 0.0.2.

## Mixed shadow lists

**A1, A2 and B1.** In the disjoint EDGE-IN current list replace rule 127 with rule 1, counting from zero. The SHA-256 of the resulting 128-rule JSON including LF is `f0fa7312575bb19e03354aa5d547b35e208d0ec6a1b8c2f4ac157640eccdf0b2`. On 0.0.6 a single-rule proof returned FULL. Two whole-list attempts each exhausted 90 seconds and returned UNKNOWN.

[The new proof](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) establishes FULL directly when an earlier rule has the same protocol and contains both address blocks and both port ranges. The prefix lengths can differ independently for source and destination. ICMP ignores ports. A deny can shadow a permit. [The generator](../control/shadow_batch.go) checks consecutive groups and uses individual proofs only where necessary. Each group's binding checks the starting index, length and reconstruction of the full input. Each individual proof still sees the original policy. Go assembles the results and compares the dense list to the independent diagnostic sweep.

[The regression tests](../control/shadow_batch_test.go) compare all positions with the single-rule generator. They check witness roles against first-match evaluation of the original JSON. They also require AnTT to reject a forged label, incorrect start, shortened group and omitted suffix.

| Fixture | Expected result |
| --- | --- |
| Original six lists of 128 or 131 rules | Same labels and witnesses as the reference, successful recheck |
| Duplicate at 127 | One group, FULL at the final position |
| One deny for /0 followed by 127 permits for /32 | One group, NONE at 0 and FULL at 1–127. Recheck returns MATCH. |
| Overlapping lists of 128 and 131 rules | Two adjacent /25s cover a /24 at index 3. An individual proof covers that position. Grouping resumes at 4 with a FULL label and includes 122 later PARTIAL rows. |

The nested case in `TestMixedShadows` uses TCP to `192.0.2.8:8443` with source hosts `203.0.113.1` through `203.0.113.127`. At [c013d78](https://github.com/glebvmx/rattle-acl-engine/commit/c013d7827a6eb3a6ec6624c62dda8d66d32caed7) the scan timed out twice. It now takes 30,439 work units for this exact input, including the sweep, labels and binding. One unit less must yield UNKNOWN without a partial report. `TestHiddenLabels` checks all 33 × 33 prefix length pairs on each address axis at the upper IPv4 endpoint. It also asks AnTT to reject false FULL labels for adjacent blocks, a wider target with the same base, a different protocol and ports outside the earlier ranges.

Each complete scan has one million default work units and 90 seconds. Each proof document has a 4 MiB limit. A new group charges the size of the original rule list. Many alternating groups and difficult positions can still exhaust the budget. A partial list cannot be returned. A FULL label by itself gives no authority to remove a batch of rules.

## Evidence identity

**A3, A4 and B2–B6.** On 0.0.6 adding a newline to a disposable copy of the shared specification invalidated equivalence and removal reports. It left the same verification, measurement, single and grouped shadow and profile results reproducible despite the changed file. The [checker](../control/checker.go) now hashes the core specification across each proof build and checks all selected module bytes. The [CLI tests](../control/cmd/acl/recheck_test.go) change the specification alone, remove its digest and substitute a different digest. [Replay](../control/cmd/acl/replay_test.go) covers profile failures. [A controlled worker](../control/verify_test.go) changes the private copy during a check.

Every `recheck` mode requires `spec_sha256`. This applies even to an empty shadow list. Each nonempty row must agree with the list. Historical reports without the field need regeneration from the original inputs. The [legacy Go receipt](go.md#verification-reports) remains available. Keep a trusted, stable checkout. Comparing digests before and after a build cannot detect every transient change or establish operator identity.

**A5, A6, B7 and B8.** On 0.0.6 identical inputs at two generations and two counter namespaces produced four byte-identical rejections. [TestLiveRejection](../control/backend_test.go) now requires distinct reports with generation, comparison mode, components and proof hashes. Only the counter mode includes a namespace. The proof covers the policy violation. The host records the attempted operation. A rejection cannot be consumed as an approval. [The CLI test](../control/cmd/acl/backend_test.go) distinguishes this result from an inconclusive check.

## Scope through v1.0.0

The [nine bounded milestones](roadmap-evidence.md) retain these limits. No installation is authorized by a report.

| Milestone | Regression | Remaining dependency or limit |
| --- | --- | --- |
| v0.4.0 | Mixed shadows and IPv4 measurements | Finite work, time and proof sizes |
| v0.5.0 | Recheck both verified outcomes | Trusted input decoding and operator constraints |
| v0.7.0 | Writer and guest interruption at five points | External lock, durable storage and independent service checks |
| v0.8.0 | Dual-stack profile checks and rejection replay | Accurate interface and zone dictionary |
| v0.9.0 | Hook matrix, traces and packet counters | Supplied packet and finite execution path |
| v0.10.0 | Tracking and reply observations | External connection state classification |
| v0.11.0 | NAT choices and reverse forwarding | Complete finite IPv4 binding inventory |
| v0.12.0 | Route selection, fallback and isolated lookups | One supplied route generation per query |
| v1.0.0 | Rejection identity, readback and rollback | One live IPv4 input profile and a trusted consumer |

**C1.** Use [the pinned compiler](verification.md#verify-locally) from offline control A on the same Rattle source revision. The previous compiler digest is no longer accepted. Live backend approvals and rejections identify the compiler actually checked. Run [the full suite](verification.md#verify-locally) on the proposed tree. Require all [257 named results](../scripts/required-tests.txt), including 97 top-level tests, plus both package summaries. The [push workflow](../.github/workflows/ci.yml) covers portable Go checks and both core archives. The full proof, isolated network and virtual guest results require separate evidence for the same revision.
