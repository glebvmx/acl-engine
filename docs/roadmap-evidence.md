# Evidence through the v1.0.0 milestone

[Roadmap](../ROADMAP.md) · [Run the suite](verification.md#verify-locally) · [Go commands](go.md#commands)

The version labels below identify development milestones. The new commands are available from this checkout. Historical release archives and tags keep their original contents.

The [0.0.8 review](review-v0.0.8.md) relates the new checks to all nine bounded milestones. It records the cost of the diagnostic sweep, label generation and group binding of a 1,024-rule fixture.

The [0.0.7 review](review-v0.0.7.md) maps the new shadow, report and rejection checks to the limits below. See the [0.0.6 verification review](review-v0.0.6.md) for the cardinality theorem, ordered shadow proof, report versioning, five interruption points and new network checks. See the [0.0.5 evidence review](review-v0.0.5.md) for the new route, volume and backend proofs, report compatibility and recovery experiments.

## What to test

| Milestone | Reproducible check | Boundary |
| --- | --- | --- |
| v0.4.0 | [TestMeasuredChanges](../control/measure_test.go) compares added and removed header counts across independent traversals, including a deny at the maximum endpoint. AnTT rejects a missing partition. | IPv4 with canonical ICMP ports. Check individual shadow labels with the separate shadow proof. |
| v0.5.0 | The [volume proof](../checks/proofs/Measure.antt) checks unauthorized expansion, missing management access and forbidden permits separately. The [report tests](../control/cmd/acl/recheck_test.go) alter a batch and a rejection. | The operator supplies protected constraints. Counts never grant an approval. |
| v0.7.0 | [TestSingleWriter](../control/live_test.go) verifies the previous, proposed and restored policies using the same saved checkpoint. | The consuming platform owns the writer lock, persistence and independent reachability checks. |
| v0.8.0 | [The profile recheck](../control/cmd/acl/recheck_test.go) checks both PASS and FAIL. A changed profile digest or binding invalidates the result. | The interface dictionary must describe the intended network. The [namespace fixture](../control/topology_test.go) tests both families on example links. |
| v0.9.0 | [TestExecutionTrace](../control/execution_test.go) checks ordered hook evaluation. Rechecking a changed trace fails even if the verdict is intact. Linux checks two ports at each of input, output and forward. | The execution query specifies one packet and an assumed path. |
| v0.10.0 | [TestTrackingViews](../control/models_test.go) covers the six state views. A changed observation in a rejection is detected on recheck. | The model trusts connection classification. The live fixture tests UDP continuity and a related ICMP reply. |
| v0.11.0 | [TestNATChoices](../control/paths_test.go) checks allocation alternatives and reverse tuples. A changed restored tuple fails recheck. A live confirmed binding survives removal of the NAT rules. | A complete finite inventory of IPv4 bindings is supplied externally. |
| v0.12.0 | [TestRouteSelection](../control/paths_test.go) checks local delivery and egress alternatives. Recheck rejects a changed path list after tunnel withdrawal. | A proof covers one input packet at one pinned generation. |
| v1.0.0 | [TestReadbackFence](../control/backend_test.go) rejects changed checkpoint bytes, different generation or namespace and ambiguous revisions. [TestCounterApproval](../control/live_test.go) compares actual kernel state across replacement and rollback. | The [backend](backend.md) accepts one IPv4 input profile. This is separate from the six offline models. |

## Additional checks across the nine milestones

| Milestones | Reproduction | Expected result |
| --- | --- | --- |
| v0.4.0 and v0.5.0 | [Measure an equivalent split and overlapping violations](../control/measure_test.go) | Splitting a permit into two moves the first matching index on half of TCP space without changing access. A packet violating both isolation and expansion counts once in `impact.violating`. A forged union fails proof checking. |
| v0.7.0 and v1.0.0 | [Simulate a lost response with a new recovery reader](../control/live_test.go) | A fresh process identifies the installed candidate using the saved journal and validates the canonical rollback. Replacing the rollback with the candidate or observing a third policy fails. |
| v0.8.0 and v0.9.0 | [Compile the IPv6 example](execution.md#compile-a-dual-stack-acl) | The result identifies rule 2. Altering an earlier IPv4 branch in both generated modules fails the structural check even when the query cannot reach it. The profile fixture compares Go execution with Linux counters. |
| v0.10.0 through v0.12.0 | [TestSplitForwarding](../control/topology_test.go) and [TestForwarding](../control/forwarding_test.go) | Each DNAT destination uses its own output. The two established replies follow the same asymmetric return path. A changed filter blocks only the second reply. The proof identifies allocation 1 and the missing management permit. |

The compiler proof covers every normalized entry list. The Linux observations cover the tested packets. The lost-response case keeps the writer alive. Separate runs interrupt both the writer and the guest before submission, before readback and after readback. They check the service removed by the candidate on TCP port 2223 alongside the protected service on port 2222. The [five recovery checks](backend.md#recovery-tests) also cover the public API, writer death, TCP return-path failure, interrupted rollback and an abrupt guest power cut. To extend these results to an installation, repeat the [platform tests](gateway.md#remaining-platform-tests) against an authenticated snapshot with a separate management endpoint.

## Tracked forwarding

[Forwarding.antt](../checks/proofs/Forwarding.antt) links connection state, NAT and routing for a finite inventory. [TestForwarding](../control/forwarding_test.go) covers successful checks and counterexamples in three views. Negative proofs remove a choice, reverse a leg or change both copies of a route. The namespace scenario checks DNAT and SNAT across rule replacement. See the [profile and exclusions](forwarding.md).

## Detecting changed evidence

[The drift tests](../control/recheck_test.go) change each input in turn, including the interface policy, execution query, tracking constraints, translation bindings and route snapshot. The final comparison rejects an altered or missing report. [The measurement test](../control/cmd/acl/recheck_test.go) reproduces an IPv4 report, then substitutes zero for the unauthorized count and expects rejection. It also changes a temporary candidate while the proof lock is held and requires the CLI to return UNKNOWN.

[The journal tests](../control/backend_test.go) reject ambiguous checkpoint records. [The live counter test](../control/live_test.go) checks a conflicting generation and a valid record before replacement, after replacement and after rollback.

## Reproduce

Use the pinned compiler with the [local setup](verification.md#verify-locally). Run the following from the repository root.

```sh
./scripts/verify.sh --netns
sha256sum -c .work/full-e2e.sha256 .work/e2e.sha256 .work/proofs.sha256
grep -E 'PASS: Test(MeasuredChanges|MeasuredRecheck|RecheckCLI|RecheckDrift|ReadbackJournal|ReadbackFence|RecoveryConsumer|SingleWriter|CounterApproval|NetworkModels|ProfileLowering|SplitForwarding)' .work/control-go.log
```

The [portable CI job](../.github/workflows/ci.yml) exercises the short Go cases and original archives. The full suite additionally checks the proofs, rejects false claims and runs the isolated kernel tests. An old receipt, missing case, failure or skip leaves verification incomplete.

## What remains outside these checks

A deployment still needs authenticated collection of live state, checks on its actual storage and management endpoint, and a recovery exercise on the intended hardware. See the [platform checklist](gateway.md#remaining-platform-tests). Separate proofs for execution, connection tracking, translation and routing do not compose into a proof of a live multi-table installation. Such a request must remain outside the transaction API.
