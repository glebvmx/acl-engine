# Engine 0.0.12 verification review

[Checklist](roadmap-v0.0.12.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.11.md)

The baseline is [Engine 0.0.11](https://github.com/glebvmx/rattle-acl-engine/tree/d849e5dac28306a9665951694602e60fd195db6e). The separate library stays at 0.0.2. Both archived core versions retain their original bytes.

## Overlapping ports

**A1–A3, B1 · v0.4.0.** In the [128-rule example](../control/port_union_test.go), three TCP rules cover destination ports 20000–45000, 0–24000 and 42000–65535, in that order. The first wins throughout its range. The next two win only on part of their ranges. The remaining 125 rules cannot win. Their cuts would yield 65 × 65 × 65 × 63 TCP cells in a full partition. On the baseline, shadow analysis exhausted the default budget. Full diagnostic comparison still exhausts the ten-million-unit maximum.

The [sweep](../control/diff.go) considers one protocol and one port axis at a time. Only rules spanning all other axes contribute to coverage. It sorts their positions by lower bound. For any prefix, advancing the right edge through adjacent or overlapping intervals either reaches 65536 or encounters a gap. Coverage grows monotonically with the prefix length. Binary search can therefore find the earliest covering prefix. Decisions keep the original order and actions. With *n* rules, the search takes O(*n* log *n*) time and O(*n*) temporary positions. Work units count traversal and proof steps. The budget does not meter individual sorting comparisons.

| Work on this fixture | Units |
| --- | ---: |
| Sweep over seven cells across all three protocols | 451 |
| Label 128 original positions | 8,264 |
| Bind the group | 128 |
| Total | 8,843 |

The scan and recheck must succeed at 8,843 units. At 8,842 the result is UNKNOWN without partial rows. The [previous complementary ranges](review-v0.0.11.md#port-coverage) and [mixed 1,024-rule case](../control/shadow_grouping_test.go) retain their budgets. Gaps, mixed axes, UDP interleaving and subnet restrictions are compared with a full sweep.

The first implementation improved only the list sweep. The single-rule reference reached its 2,048-leaf limit at index 121. Individual containment proofs now also omit cuts after port coverage. The test checks this position in AnTT against the complete original list and compares all 128 reports with the individual search. Both paths share the prefix helper. As an independent check, [TestPortPrefixGrid](../control/port_prefix_test.go) enumerates 160,000 ordered four-rule lists over four equal buckets on each port axis. It finds the first winner in all 16 cells by direct inspection. This finite test covers every ordering on that grid. General proofs still rely on [AnTT](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt), and arbitrary unions can still exhaust the budget.

## Operator interface inventory

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** On the baseline, ten coordinated mutations to generated proof inputs passed. The two normalized modules agreed on the same changed names or zone assignments. The mutations left decisions and input hashes intact. These experiments demonstrate a gap in proof coverage. They do not establish an unauthorized transaction through the API.

A [separate projection](../control/network.go) now reads the validated operator map, sorts names, deduplicates zones and assigns IDs starting at two. AnTT compares those values with the submitted inventory for profile and replay, tracking, translation, routing and forwarding. The [negative tests](../control/state_source_test.go) include all six tracking views and an unused view of a rejected forwarding case. Other checks retain IPv6 witnesses, hook execution, ordered translations, reply paths, route withdrawal, 32 forwarding choices and 128 routes. Input decoding, projection, collection and inventory completeness remain trusted.

## Live approvals

**A6, B3, B8 · v0.7.0 and v1.0.0.** On the baseline, changing the checkout's `.bazelrc` or `control/go.mod` in a private copy left report preflight and consumption valid. The [tests](../control/approval_guard_test.go) change one byte after verification and inspect the returned batch without applying it. The exact mode exercises the Bazel file and the counter mode exercises the Go module file. Both modes now require both digests under the existing `components.model_sha256` field.

Restoring the bytes makes preflight succeed again. A failed consumption spends the grant. A new approval is required. The hashes cover these files at the time of checking. The runner, toolchain, actual build and exclusive writer remain trusted. The [recovery tests](backend.md#recovery-tests) include rollback and five guest power cuts.

## Verification logs

**B2 · v0.5.0.** Two copies of the previous full log moved a child RUN before its parent or a child PASS before the parent's result. The old checker accepted both. The [log checker](../scripts/check-results.awk) now enforces parent order for the serial Go suite, including nested guest recovery results. The [synthetic cases](../scripts/check-results.sh) cover both packages. The [overlapping obligation tests](../control/audit_test.go) still require the exact violation union. These checks assume a trusted runner.

**C1.** The [list](../scripts/required-tests.txt) retains all 350 previous results and adds 18, including six new top-level tests. Portable CI checks short tests, both archives and the synthetic logs. The [full procedure](verification.md#verify-locally) also requires offline proofs, both complete Go runs, guest recovery, isolated traffic and three matching manifests. Independent review, main CI and monitoring must refer to the same revision.

All nine bounded milestones remain **Checked within limits**. The supported packet model and deployment authority are unchanged.
