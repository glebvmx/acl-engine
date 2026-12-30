# Engine 0.0.15 verification review

[Checklist](roadmap-v0.0.15.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.14.md)

The baseline is [Engine 0.0.14](https://github.com/glebvmx/rattle-acl-engine/tree/2db62532f3745fd6a5d6f7f42ecd013114816cdd). The standalone library remains at 0.0.2. The two archived packages retain their original bytes.

## Two-axis coverage

**A1–A3, B1 · v0.4.0.** The [two new TCP examples](../control/axis_pair_union_test.go) each have 128 rules. In one, the first four rules cover all four quadrants of the source and destination IPv4 spaces. In the other, different destination port ranges overlap on each half of the source port range. Both leave 124 rules with no possible first match. The baseline exhausted the default budget on both.

The [search](../control/diff.go) still prefers a cover on one axis. It now tries all six pairs of address and port axes for TCP and UDP. ICMP has just the pair of addresses. It considers at most the first 32 rules per protocol and leaves at least one rule to skip. The first axis has at most 65 bands. In each band the second axis must have gapless coverage from rules spanning the band and every other axis. The largest required prefix across bands covers the entire domain. Sorting temporary interval positions leaves first-match order intact.

| Example | Sweep | Labels and trees | Binding | Total |
| --- | ---: | ---: | ---: | ---: |
| Address quadrants | 468 | 8,256 | 128 | 8,852 |
| Port overlaps | 462 | 8,268 | 128 | 8,858 |
| [Earlier address and port cover](../control/rectangle_union_test.go) | 464 | 8,268 | 128 | 8,860 |

For both new inputs the tests compare every label and witness with individual proposals, verify the shared certificate and binding, replay the group, and check index 127 separately with AnTT. One unit below each exact budget returns UNKNOWN without partial labels. The full diagnostic comparison still exhausts 10,000,000 units. The budget excludes individual sort comparisons.

The [grid](../control/axis_pair_prefix_test.go) compares 32,768 five-rule lists per protocol with direct first winners over eight cells. Boundary tests check positions 32 and 33, the last address or port, and a change of protocol. A missed cover leaves the full traversal in place. Three or four interacting axes can still exceed the budget.

## Explicit filter chains

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** A packet leaving an IPv4 interface bypasses an IPv6 input chain. The baseline accepted [fifteen coordinated edits](../control/chain_source_test.go) to both generated modules with the same observed trace, verdict and input hashes. This experiment measures what the proof checks. It does not demonstrate an unauthorized operation through the API.

[Go](../control/chain_source.go) now reads the validated snapshot again. It reconstructs the schedule by hook, signed priority and name. For every base it follows all calls and transfers, including paths the query skips. AnTT checks schedule entries, defaults, branch conditions, verdicts, continuations, event labels and inventory. Each branch has a local equation so shared targets stay shared. The [ordering test](../control/hook_binding_test.go) also changes the reference projection to isolate the strict priority check.

The parser and reference generator remain trusted. Unreferenced regular chains receive input validation only. Empty targets that both lower to a return cannot be distinguished by that instruction. The [extended profile](profile.md), [tracking](tracking.md), [translation](translation.md) and [routing](routing.md) retain their existing model boundaries. The execution changes apply to the finite programs described in the [execution guide](execution.md#checked-boundary).

## Snapshot changes during verification

**A6, B3, B8 · v0.7.0 and v1.0.0.** In [private copies](../control/live_drift_test.go), the baseline returned a checked violation after the current policy or operator file changed. Replacing a candidate or incrementing a running counter during proof checking still produced a grant. Consumption already checked the inputs separately. No test applied a stale transaction.

[Live verification](../control/backend.go) now rereads all four files after checking the proof and its dependencies. Any byte change observed at that point produces UNKNOWN, with neither a grant nor a violation witness. During replay, [the CLI](../control/cmd/acl/backend_recheck_test.go) preserves the snapshot mismatch diagnostic, including when the verifier detects the change before the final report comparison. Counter refresh is still available at consumption under its existing restrictions. Changes reversed between observations may escape detection. The caller must retain exclusive control through readback and application.

## Complete Go runs

**B2, C1 · v0.5.0 and suite evidence.** The baseline Go entry point accepted a synthetic log with both successful package summaries and the entire guest subtree missing. Both full modes now require QEMU and check the [manifest](../scripts/required-tests.txt). The [portable tests](../scripts/check-results.sh) simulate explicit and discovered launchers, a relative path, omitted guest results, and failing vet or test commands. Only the network suite replaces the full verification receipt.

The list retains all 407 earlier names and adds 26. Each full log must contain 433 results including 152 top-level tests. The [verification procedure](verification.md#verify-locally) also requires offline proofs, isolated traffic, rollback, five guest power cuts and matching manifests. Independent review, main CI and monitoring must cover the same revision. Portable CI uses synthetic logs and the short suite.

The nine bounded milestones remain **Checked within limits**. These changes grant no additional deployment authority.
