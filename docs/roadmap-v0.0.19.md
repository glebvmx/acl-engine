# Rattle ACL Engine 0.0.19 roadmap

[Project roadmap](../ROADMAP.md) · [Engine 0.0.18 baseline](core-v0.0.3.md) · [Core 0.0.4 checklist](core-roadmap-v0.0.4.md)

**Implemented in the [Engine candidate](profile-measure.md).** Checkboxes track implementation. Release tag and download checks follow authorized publication.

**Scope.** Provide a checked offline measurement for the [dual-stack profile](profile.md). An operator should be able to answer which interface pairs gain access and how many IPv4 or IPv6 headers violate a constraint, even after the first counterexample. Keep `profile` for the policy decision and [IPv4 measure](go.md#checked-volumes) for the existing IPv4 format.

## A. Define the report

- [x] **A1. Capture one snapshot.** Provide `acl profile-measure CURRENT CANDIDATE OPERATOR` and a Go entry point using the [profile inputs](profile.md#inputs-and-meaning). Capture all three documents once, retain their exact digests and validate all five ordered rule lists and the inventory before traversal. Reject malformed or unreachable invalid rows.
- [x] **A2. Enumerate contexts.** Reuse [interface semantics](../checks/proofs/Interfaces.antt). Order slots by absence, residual class and sorted names. Enumerate ingress then egress, excluding only the pair of two absent slots. Report IPv4 before IPv6 for each pair, including zero rows. For N names require exactly `2 × ((N + 2)^2 − 1)` rows.
- [x] **A3. Publish a versioned schema.** Specify `dual-stack-volumes/v1` with ingress, egress, family and the eight [counts and impact fields](go.md#checked-volumes) per row. Encode nonnegative counts as canonical decimal strings. Count each normalized header once within a row. The residual slot represents one class. Do not sum across rows as though they represented distinct packets.
- [x] **A4. Separate measurement from approval.** Return a complete checked report and exit 0 even for nonzero violations. Return UNKNOWN and exit 2 with no counts on invalid input or incomplete checking. Never issue an approval, ruleset or transaction. Keep the current `profile`, `replay`, `measure` and backend contracts unchanged.

## B. Connect Engine to Core

- [x] **B1. Prove the guard projection.** For each context derive one enable bit per submitted entry from direction, interface and zone guards. In AnTT relate all five Core decisions to [Profile.winner](../checks/proofs/Profile.antt), preserving the original index across skipped entries. Reject a flipped bit or a renumbered winner, including a same-action replacement.
- [x] **B2. Traverse beyond violations.** Reuse the [profile partition search](../control/profile.go) with a measurement path that visits every root and leaf. Recheck leaf representatives on the full lists. Feed all six trees per context to Core. Exercise a first violation on IPv4 followed by a different violation on IPv6.
- [x] **B3. Check all eight numbers.** Accumulate widths and products with Go arbitrary-precision integers. Bind every row to [Core cardinality proofs](core-roadmap-v0.0.4.md#c-expose-and-challenge-the-result). Check exact coverage of the context grid and both families. Reject a missing, duplicate, reordered or relabelled row, including an omitted zero row.
- [x] **B4. Bind and recheck evidence.** Add `acl recheck profile-measure CURRENT CANDIDATE OPERATOR REPORT`. Verify input, model and proof digests, independently projected guards and predicates, name tables and zone assignments. Regenerate evidence without trusting paths in the report. Require MATCH only for a complete match. Reject stale snapshots, unknown fields and changed decimal values.

## C. Verify observable behavior

- [x] **C1. Pin a one-header change.** Use the example below. Require exactly 30 rows, one added IPv6 header and one isolation violation in the WAN input row. The exception keeps unauthorized at zero. Reverse the operands and check one removal. Repeat with the WAN exception removed to check overlapping flags and their union.
- [x] **C2. Preserve winner identity.** With the [empty current](../examples/current.json) and [approved candidate](../examples/profile-approved.json), require one IPv6 WAN header to move from implicit deny to explicit deny at index 1. Count only a winner change for that header. In a mixed fixture, insert an IPv6 rule before a single IPv4 permit. For matching IPv4 headers require the winner to move from 0 to 1 with no access change. In a separate IPv4-only fixture without guards, compare all eight fields of each IPv4 row with the existing IPv4 measurement.
- [x] **C3. Challenge interface and arithmetic boundaries.** Cover input, output, forwarding, same-link pairs, absent and residual slots, negated names and zones. Swap LAN and WAN assignments under fixed name rules. Check an IPv6 /0 transport permit worth `2^288` in one context, a one-header gap at port 65535 and a singleton ICMPv6 pair. Cross-check small fixtures by enumeration.
- [x] **C4. Bound the complete operation.** Share one work budget and the 2,048-leaf limit across all contexts and roots. Retain the [profile limits](profile.md#evidence-and-limits), proof size and timeout. Test exact budget and one unit short, cancellation, excessive leaves and failed proof checking. Require no partial results. Record work, leaves, proof bytes and elapsed time for 0, 2 and 12 named interfaces.

### Proposed acceptance example

```sh
.work/acl profile-measure examples/profile-approved.json examples/profile-rejected.json examples/profile-operator.json
```

The [candidate](../examples/profile-rejected.json) changes one WAN deny into a permit. The [operator](../examples/profile-operator.json) both exempts and forbids that header. In the row with ingress `name:wan0`, egress `absent` and family 6, the only affected header is UDP from `[::1]:43000` to `[::1]:42000`. Both winning indices are 1. All fields in the other 29 rows are zero.

| WAN input variant | Added | Removed | Unauthorized | Isolation | Unauthorized and forbidden | Violating |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Supplied exception | 1 | 0 | 0 | 1 | 0 | 1 |
| WAN exception removed | 1 | 0 | 1 | 1 | 1 | 1 |
| Original operands reversed | 0 | 1 | 0 | 0 | 0 | 0 |

Missing management and same-action index changes are zero in all three variants. A successful measurement of the first variant must coexist with a FAIL from `profile`.

## D. Qualify the version pair

- [x] **D1. Adopt the checked Core.** Develop B against the local Core 0.0.4 checkout. After [Core D2](core-roadmap-v0.0.4.md#d-qualify-the-public-package), verify the pinned archive in a separate consumer. Align the module, example, version output and archive checks. Include every new imported proof module in the relevant model digests and live component checks. Test drift in private copies.
- [x] **D2. Preserve existing behavior.** Run the IPv4 count and witness cases, mixed lookup sizes, the 537 and 643 unit comparisons, profile replay and zone changes. Keep execution, tracking, translation, routing, forwarding, both live approval modes and recovery regressions. Document the new command, schema, trust in decoding and snapshots, report migration and any required approval refresh.
- [x] **D3. Require complete evidence.** Extend the [test manifest](../scripts/required-tests.txt) from the 456-result baseline. Require [offline verification](verification.md#verify-locally), both full runs with every named result and five guest power cuts each, independent review and green CI for the same integration revision. Record both source revisions, archive pin, commands and receipts. After authorized publication, verify both release tags and the downloaded artifacts.

The proposed Engine tag is `v0.0.19`. Complete Core D1–D2 before final Engine qualification. Use one reviewed integration revision for Engine D3 and Core D3. This milestone leaves traffic frequency, reachability, connection state, NAT and live IPv6 installation outside the measurement.
