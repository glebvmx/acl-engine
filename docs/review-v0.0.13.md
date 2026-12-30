# Engine 0.0.13 verification review

[Checklist](roadmap-v0.0.13.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.12.md)

The baseline is [Engine 0.0.12](https://github.com/glebvmx/rattle-acl-engine/tree/947bdf63ea13e4c775438303f5ad97a01131659f). The core remains at 0.0.2. Both archived libraries retain their original bytes.

## CIDR coverage

**A1–A3, B1 · v0.4.0.** In the [128-rule example](../control/cidr_union_test.go), the first TCP rule denies destinations in `128.0.0.0/2`. The second permits `128.0.0.0/1`, so its first reachable destination is `192.0.0.0`. The third permits `0.0.0.0/1`. Every destination has a winner. The remaining 125 rules introduce many boundaries but cannot win.

The baseline exhausted the default budget. The [new sweep](../control/diff.go) treats each source and destination address range as a half-open interval in the same search already used for ports. A rule contributes to a cover on one axis only if it spans every other axis of the protocol. Once those intervals cover the axis, adding rules cannot reopen a gap. The search can omit later cuts without reordering decisions. Full diagnostic comparison still exhausts its maximum budget on this input.

| 128-rule fixture | Sweep | Labels and trees | Binding | Total |
| --- | ---: | ---: | ---: | ---: |
| Three destination blocks | 455 | 8,259 | 128 | 8,842 |
| Two source halves | 436 | 52,545 | 128 | 53,109 |
| Source gap | 51,858 | 24,636 | 128 | 76,622 |

Each case checks the exact budget and requires UNKNOWN without partial rows one unit below it. The [two halves](../control/shadow_grouping_test.go) previously required 87,511 units. A fresh report also rechecks at that budget. Single-rule proposals and group labels share the prefix search. AnTT checks the original ACL, including a separate proof for index 127 in the destination example.

The [independent grid](../control/port_prefix_test.go) uses direct first winners in 16 cells. There are 14 source or destination CIDR choices from /0 to /2, counting /0 on each axis. All 38,416 ordered four-rule lists and the earlier 160,000 port lists are tested. The last-address cases leave only `255.255.255.255` reachable, restrict a port or change the other axis or protocol. General multidimensional covers can still exhaust work or proof limits. The work budget excludes individual sort comparisons.

## Ordered rule conditions

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** On the baseline, eleven [coordinated mutations](../control/guard_source_test.go) passed after changes to both generated AnTT modules. The input hashes and observed outcomes stayed the same. These are proof-input experiments. They establish no unauthorized operation through the public API.

For current, candidate, exceptions, management and forbidden, the [binding](../control/network.go) projects each row's direction and ingress and egress selectors separately from rule normalization. AnTT extracts the ordered guards of the submitted rows and checks equality. This includes negation, skipped rules, all six tracking views and an unused forwarding view. Execution applies the same check to `snapshot.acl`. Arbitrary chain programs retain their previous checks. The projection still trusts Go for parsing, name lookup and encoding. This change does not independently decode packet predicates in AnTT.

## Live checkout identity

**A6, B3, B8 · v0.7.0 and v1.0.0.** In the [checkout tests](../control/checkout_test.go), the baseline failed to verify through a symlink followed by `..`. Separately, both live modes returned a batch after a symlink switched to a different checkout containing identical component and proof bytes. The tests inspected the returned bytes without applying them.

[Verification](../control/backend.go) and [report rechecks](../control/live_recheck.go) resolve the physical directory before joining file names. A grant remembers directory identity in memory and checks both the caller path and the resolved path before releasing a batch. A failed attempt spends the grant. The tests also replace a directory at an unchanged path. These checks assume one trusted writer. They cannot exclude transient changes between observations or reuse of a filesystem identifier. Saved reports remain portable and confer no authority.

## Serial test evidence

**B2 · v0.5.0.** The baseline accepted six modified full logs. Swapping two sibling starts or two sibling results preserved every name and parent record in traffic, nested guest recovery and CLI rechecks. The [checker](../scripts/check-results.awk) now compares the required host results with their observed start order. Review found another case on the first candidate. Moving the last grandchild start past its top-level result kept both sequences in order. The checker now closes the entire family at the top-level result, even if the immediate parent's result is still pending. The [synthetic cases](../scripts/check-results.sh) also exercise this in portable CI. These checks depend on serial execution and a trusted runner. They cannot detect a consistent permutation of both sequences.

**C1.** The [manifest](../scripts/required-tests.txt) retains all 368 earlier names and requires 388 results including 141 top-level tests. The [full procedure](verification.md#verify-locally) also requires offline proofs, guest recovery, isolated traffic, and three matching manifests. Independent review, the main push workflow and monitoring must match the same revision. Portable CI checks the short suite, log parser and both archives.

The nine bounded milestones remain **Checked within limits**. The packet model and deployment authority are unchanged.
