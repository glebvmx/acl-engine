# Engine 0.0.14 verification review

[Checklist](roadmap-v0.0.14.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.13.md)

The baseline is [Engine 0.0.13](https://github.com/glebvmx/rattle-acl-engine/tree/3da2065494799f745b0a2b53fc3e252cce823a9a). The core stays at 0.0.2. Both archived libraries retain their original bytes.

## Address and port coverage

**A1–A3, B1 · v0.4.0.** The first four rules in the [128-rule TCP example](../control/rectangle_union_test.go) split the destination address space into halves. On the lower half the port ranges overlap from 30,000 through 32,767. On the upper half they overlap from 16,000 through 19,999. Every packet has a winner among those four rules, yet no individual rule spans all addresses or all ports. The other 124 rules can never win. The baseline exhausted the default shadow budget trying to split their ranges.

The [prefix search](../control/diff.go) first looks for the existing single-axis cover. If none exists, it tries one address and one port axis among the first 32 rules per protocol, leaving at least one rule to skip. Up to 64 internal address endpoints divide the address space into at most 65 bands. For each band the search admits only rules covering the band and both other axes. When their port intervals leave no gap, the band has a winner everywhere. The largest required prefix across bands therefore covers the whole protocol. Sorting interval positions leaves the original winner order intact.

The new sweep visits eight cells. It spends 464 units on traversal, 8,268 on labels and trees and 128 on binding, for **8,860** in total. At 8,859 the operation returns UNKNOWN without partial labels. The test compares all 128 proposals with individual results, checks the group with AnTT, replays it and separately verifies index 127. Full diagnostic comparison still exhausts 10,000,000 units.

The [grid](../control/rectangle_prefix_test.go) checks every ordered five-rule list drawn from eight rectangles against direct first winners. It also exercises gaps on all four axes, a different protocol and covers closing at position 32 or 33. A missed optimization leaves the normal traversal in place. The existing 38,416 CIDR and 160,000 port cases retain their budgets. Work units exclude individual sort comparisons. General covers and large certificates can still exceed the limits.

## Ordered packet predicates

**A4–A5, B4–B7 · v0.8.0 through v0.12.0.** On the baseline, all eleven [coordinated mutations](../control/predicate_source_test.go) passed proof checking. The experiment changed both generated modules while keeping the file hashes and observed outcome fixed. It tests the proof boundary without submitting an unauthorized change through the API.

[Go](../control/network.go) now derives a separate list from the validated rows, bypassing the classifier's half-open spans and protocol table. AnTT compares it to the submitted entries in order, including duplicates and skipped rules. The compared fields are family, masked addresses, prefix lengths, protocol, both inclusive port ranges and verdict. ICMP and ICMPv6 use the full port interval in this model. Direction and interface guards retain their own checks.

Coverage includes current, candidate, exceptions, management and forbidden, including all six tracking views. The negative cases include a shadowed IPv6 permit, a masked translation prefix, a routing destination, a forwarding entry in an unused view and a compiled [execution](../control/execution.go) rule. The execution projection applies to `snapshot.acl`. Arbitrary chain programs keep their existing execution checks. Go still parses the input and constructs the reference terms. AnTT does not parse JSON or attest to a running kernel.

## Recheck source identity

**A6, B3, B8 · v0.7.0 and v1.0.0.** The baseline omitted `control/recheck.go` and `control/live_recheck.go` from its [component list](../control/backend.go). In private copies, a one-byte change to the former in exact mode or the latter in counter mode left preflight and consumption successful. No modified source was executed and no returned batch was applied.

The [tests](../control/live_inputs_test.go) now require both digests. A changed source fails preflight and spends the grant on attempted consumption. Restoring the original file restores preflight only. A saved rejection missing either digest fails before opening a missing policy operand. Rechecks grant no authority. Component hashes assume a trusted checkout and writer. They do not establish build provenance or exclude transient changes between observations.

## Full test evidence

**B2 · v0.5.0.** The old checker accepted nine copies of the full log with an extra start, result or pair under traffic, CLI recheck or nested recovery. The [checker](../scripts/check-results.awk) rejects unlisted host events at the expected indentation. The [synthetic cases](../scripts/check-results.sh) include a duplicate-style name ending in `#01`. Guest output at another depth cannot replace a host result. These checks assume a trusted serial runner. A consistent reordering of starts and results can still preserve their relative order.

**C1.** The [manifest](../scripts/required-tests.txt) keeps all 388 earlier names and requires 407 results, including 147 top-level tests. The [procedure](verification.md#verify-locally) requires offline proofs, both full runs, isolated traffic, five guest power cuts and matching manifests. Independent review, the main push workflow and monitoring must cover the same revision. Portable CI checks the short suite, log parser and both archives.

All nine bounded milestones remain **Checked within limits**. The packet model and deployment authority are unchanged.
