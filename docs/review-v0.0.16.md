# Engine 0.0.16 verification review

[Checklist](roadmap-v0.0.16.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.15.md)

The baseline is [Engine 0.0.15](https://github.com/glebvmx/rattle-acl-engine/tree/ff4d644503e0276ecfd8605ad9727c60a929dacf). The standalone library remains at 0.0.2. Both archived packages keep their original bytes.

## Shadow analysis

**A1–A3, B1 · v0.4.0.** Two [128-rule TCP policies](../control/volume_union_test.go) exhausted the baseline shadow budget. The first eight or sixteen rules cover the whole protocol. The second rule overlaps a deny and can still win on part of its range. Later rules introduce many boundaries but can never win.

After trying one axis and then pairs, the [shadow sweep](../control/diff.go) can now check three or four fields together. For each box, it finds the first rule covering the lowest corner. If that rule covers the box, retaining its position and every earlier rule suffices. Otherwise an upper edge of the rule splits the box into two smaller boxes. Both must be covered. Taking the largest required prefix across all leaves preserves every possible first winner.

| Fields | Cells | Sweep | Labels and trees | Binding | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| Both addresses and source port | 11 | 537 | 8,259 | 128 | 8,924 |
| Both addresses and both ports | 19 | 643 | 8,259 | 128 | 9,030 |

The tests pin the input bytes, compare all positions and witnesses against individual proposals, replay each shared certificate and binding, and prove position 127 separately. One unit less returns no partial labels. Full diagnostic comparison still exhausts 10,000,000 units on both examples.

The additional search considers at most 32 rules per TCP or UDP list, leaving at least one rule outside the probe. A shared allowance of 63 splits bounds the search to 127 box visits. This preprocessing has a separate limit and is excluded from the sweep charges above. A gap or a failed search leaves the original list intact. General coverage can still exceed the budget. The [UDP grid](../control/volume_prefix_test.go) compares 65,536 lists over 16 packet classes with direct first matches. It also tests all four triples of fields, the last packet, a protocol change, rules 32 and 33, and the first split beyond the limit.

## Ranked route tables

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** The baseline accepted [four coordinated edits](../control/ranked_source_test.go) to the ranked lists in both generated modules. Removing a backup, changing the IPv6 default metric, duplicating a local route or swapping tied rows left the selected paths intact. These are proof mutation tests. They do not show a change to the input files or the applied policy.

The [routing](../control/routing.go) and [forwarding](../control/forwarding.go) bindings now require `ranked_complete`. AnTT reconstructs the list from declared rows, in descending order of prefix length and ascending order of metric. Inserting each earlier row before ties preserves source order. The check covers unused rows and rows with no active outputs. The reverse-order test places the winner last in a 128-row source table. The existing checks on original indices, active outputs and optimality remain in place.

This is a check on a concrete projection. Parsing, validation and emission of the reference rows remain trusted Go operations. The [dual-stack profile](profile.md), [filter execution](execution.md), [connection tracking](tracking.md) and [translation](translation.md) retain their existing limits. Forwarding still covers at most 32 choices and 128 routes.

## Consuming a live approval

**A6, B3, B8 · v0.7.0 and v1.0.0.** On the baseline, modifying a [private input](../control/consume_drift_test.go) after the first read during consumption could still produce a transaction. The tests change the current or candidate file in exact mode, and the operator or running file in counter mode. They never submit these transactions.

[Consumption](backend.md#from-evidence-to-a-single-transaction) now compares all four input digests again after checking the evidence. In counter mode it compares the actual refreshed listing and preserves the audit of that refresh. Each mismatch spends the grant without releasing a batch. Restoring the files cannot revive it. A change reversed between observations can still escape detection. The caller must control all writers through application and readback.

## Serial test evidence

**B2, C1 · v0.5.0 and suite evidence.** Moving a child start and its matching result together past the next sibling preserved both flat sequences and passed the baseline [log checker](../scripts/check-results.awk). The checker now tracks the active branch at each depth. The [portable test](../scripts/check-results.sh) exercises that ordering without needing a guest.

The first full Go run hit its 40-minute package timeout after 115 top-level results. The active test had run for two seconds. The [launcher](../scripts/verify.sh) now allows each serial package 75 minutes. The 90-second deadline for individual proofs stays in force. A timed-out run supplies no completion evidence.

The [manifest](../scripts/required-tests.txt) keeps all 433 previous names and adds 17. Both full modes require 450 results, including 159 top-level tests. The [verification procedure](verification.md#verify-locally) requires offline proofs, isolated traffic, five guest power cuts and matching manifests. Independent review, main CI and monitoring must cover the same revision. Portable CI exercises the short suite and synthetic logs.

The nine bounded milestones remain **Checked within limits**. These checks grant no additional deployment authority.
