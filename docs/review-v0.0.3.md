# Verification review for v0.0.3

[Roadmap](roadmap-v0.0.3.md) · [Previous observations](review-v0.0.2.md#follow-up-review) · [Library](library.md)

This review covers the optional Go verifier, test programs and AnTT checks at [commit `3812a7c`](https://github.com/glebvmx/rattle-acl-engine/commit/3812a7c266f3a73351b2ea1670ec44e69b5e05b0). The standalone library remains at 0.0.2. The [original criteria](review-v0.0.2.md#historical-checks) and [release checklist](review-v0.0.2.md#release-checklist) retain their original evidence.

## Findings and limits

| Checks | Observation | Scope |
| --- | --- | --- |
| A1–A3 | One UDP datagram between two snapshots invalidated v1. With the optional v2 mode, exactly one of two callers obtained the checked transaction. The isolated writer installed it, checked delivery, restored the previous policy and read it back. | [The tests](../control/live_test.go) exercise the Linux behavior. The caller must pin the namespace, serialize writes and fence generation changes, including resets that could be hidden between observations. |
| B1–B3 | For two matching denies followed by a permit, deleting either deny preserved access. Deleting both opened TCP port 443. Deleting both identical permits lost access through implicit deny. | [AnTT](../checks/proofs/Removal.antt) checks the requested subsequence and positional map on submitted rows. The same binding checks access equality or a concrete difference. [Recommendation](../control/removal.go) requires the original input, unchanged evidence and a successful comparison. |
| C1–C3 | The rejected profile and two successive replays returned FAIL with exit 1. The three file digests, violation set and rule indices stayed identical. One-byte input changes and altered witnesses yielded UNKNOWN with exit 2. | [The CLI](../control/cmd/acl/replay_test.go) invokes a fresh proof check on valid inputs. A replay grants no permission to install rules. |
| D1–D3 | [32 measurements](partition-memory.csv) cover both traversal paths, both outcomes and disjoint and nested intervals at four sizes. Measured and unmeasured traversals agreed. | [Accounting](scaling.md#peak-partition-storage) tracks live partition buffers. The tests check sibling lifetimes and discard partial results on cancellation, exhaustion and the leaf limit. |

For the positive 1,024-rule case, diagnostics peaked at 934,056 bytes for disjoint intervals and 1,146,792 for nested intervals. Certificate traversal peaked at 933,951 and 2,803,301 bytes respectively. Both certificates had 1,049 leaves. Leaf count alone would miss this difference. Probe storage, allocator overhead and memory of the external checker are outside these peaks.

## Acceptance evidence

Follow the [verification procedure](go.md#verification) with both historical Git commits available. The offline, Go and network runs used identical source inputs with the Python interpreter unavailable. The offline run passed 47 tests. Both the Go-only run and the full run included 55 top-level Go tests, seven network scenarios, 22 counter comparison subtests and five replay regressions. [Five negative checks](../scripts/verify.sh) rejected incorrect contracts, the wrong index, invalid mutation and false IPv6 and IPv4 claims. [Four additional checks](../control/removal_test.go) rejected substitutions of the deletion set, survivor map and candidate rows.

All three runs reproduced the same 32 measurement rows byte for byte. A separate command-line run on these sources produced identical JSON for the rejected profile and both replays. Dropping both denies introduced the checked HTTPS flow. Duplicate positions and exhausted budgets returned UNKNOWN.

The [shared classifier cases](../control/parity_test.go) cover protocol and port boundaries, first-match actions, original indices, a miss, ICMP normalization and a shadowed invalid prefix. The [Rattle client](../wire/src/main.rt) also ran against each of the two original tagged source archives. The kernel comparisons took place in disposable network namespaces.

| Evidence at the tested commit | SHA-256 |
| --- | --- |
| Offline run log | `e72b1a40c60e0279f195653af2e15beaff8a91bc1b05160d5734dd7b40cfde6c` |
| Go-only run log | `40174a7aeab5d17c1da8276de3322645fc379833ff42ddbfdf773029566345c7` |
| Input manifest | `5da22116df6a1c01457ed28395f411f12e5225b0d796ca4d92db43c77586321d` |
| Proof artifact manifest | `458d000037c397452a4f01cc086383068b043e0b79ec5ce84ded85d0bfd831fc` |
| Go test log from the network run | `9de2953dea1cde21bada4d807791baca7fd58a889cfbc671056739e286db5239` |
| Full verification manifest | `cb063623be11d1a9eed7f368281f33fe46d21b508cff0459a1cfa4ab7c7c6fb1` |
| Raw storage measurements | `ac6884a3194c687989d78bfa3c0854a7ba1067552347817c4c90d20d21308c4f` |

These digests identify the recorded run. A rerun can have different durations and log hashes. Compare the inputs, proof results, test names, measured outputs and rejection cases when reproducing it.

## Independent review

The first code review of [the implementation](https://github.com/glebvmx/rattle-acl-engine/commit/6adb4d75a68cfae19c61ddecbc683148d75b256d) found two gaps. Both reproduced in regression tests before correction.

1. A different genuine witness for the same violation could pass replay. Dropping a model digest could also bypass that comparison. The updated [replay test](../control/cmd/acl/replay_test.go) substitutes another source port within the same violating interval and independently removes each of the four model digests. Each change now returns UNKNOWN. Replay repeats the deterministic profile traversal within the supplied budget.
2. A violation on the last protocol could return completed TCP and UDP trees alongside the witness. The new [ICMP case](../control/storage_test.go) passes the lower-corner probe, finds the violation at source 128.0.0.0 during traversal and checks that the result contains only the counterexample. Earlier trees still contribute to the peak while they are live.

A follow-up review of [the correction](https://github.com/glebvmx/rattle-acl-engine/commit/3812a7c266f3a73351b2ea1670ec44e69b5e05b0) confirmed both fixes. The reviewer inspected the code. The execution evidence above comes from separate lab runs. Neither review nor test output gives a caller permission to modify a live firewall.
