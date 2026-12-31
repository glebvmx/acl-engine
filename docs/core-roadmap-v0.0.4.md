# Rattle ACL Core 0.0.4 roadmap

[Project roadmap](../ROADMAP.md) · [Core 0.0.3 baseline](core-v0.0.3.md) · [Engine 0.0.19 plan](roadmap-v0.0.19.md)

**Implemented in the [Core candidate](core-v0.0.4.md).** Checkboxes track implementation. Release download verification follows authorized publication.

**Scope.** Given five ordered mixed policies and a partition supplied by a caller, prove exactly how many normalized headers change access, change winner or violate an obligation. The public Bazel target should check the answer even when some headers violate policy. Keep certificate search, JSON, interface names and installation outside Core.

[Core 0.0.3](https://github.com/glebvmx/rattle-acl-engine/releases/tag/core-v0.0.3) checks one mixed packet. The baseline supplied an [IPv4 cardinality proof](../specs/Measure.antt) and an [interface-aware safety proof](../checks/proofs/Profile.antt). Use them as references. The new public proof must depend only on Rattle and Core.

## A. Define the measured domain

- [x] **A1. Fix the six roots.** Define TCP, UDP and the appropriate control protocol for each family in [AnTT](../specs/Lib.antt). Prove that every valid header belongs to exactly one root. Exclude fragments, wrong-family ICMP, oversized fields and nonzero control ports.
- [x] **A2. Keep original positions.** Allow a caller to mark each predicate enabled or disabled for one fixed context. Validate every predicate before matching. A disabled slot still advances the zero-based index. Reject a missing or extra enable bit and an invalid disabled rule after a winner.
- [x] **A3. Relate the new model to classification.** Prove that enabling every slot gives the full `mixed_classify` decision and `mixed_audit` result. On embedded IPv4 policies, prove agreement with `checked_audit` for the IPv4 roots. Exercise explicit deny at zero and implicit deny.
- [x] **A4. Specify the eight sets.** Reuse the [IPv4 measurement meanings](go.md#checked-volumes). Prove that added and removed access are disjoint, that only unauthorized access and isolation can overlap among violations, and that an exception cannot suppress isolation. Cover a change of winner with unchanged action.

## B. Check a proposed partition

- [x] **B1. Validate each split.** Reuse the [coverage tree](../specs/Coverage.antt) where possible. Require an internal pivot with `lo ≤ pivot < hi` on one of the four axes. Prove that the two nonempty closed children partition their parent. Reject cuts outside the box and a cut on a singleton.
- [x] **B2. Prove uniform first matches.** For each accepted leaf, derive the same valid decision, action and original position everywhere on that leaf for each of the five lists. Reject a leaf hiding an earlier /128 match even if the later action agrees. Accept a uniform leaf with nonzero violation flags.
- [x] **B3. Check the whole domain.** Check one tree per fixed family and protocol root against the same five operands. Derive the root bounds inside the checker. Demonstrate rejection of a missing root, an invalid suffix in the other family and a tree that omits a required split.
- [x] **B4. Prove exact cardinality.** Extend the finite indicator sum in [Measure](../specs/Measure.antt) to both address widths. Prove that a checked tree sum equals direct membership cardinality for any audit predicate. Use mathematical naturals for widths, products and totals, including `2^128` as an exclusive upper bound.

## C. Expose and challenge the result

- [x] **C1. Export checked family totals.** From the public target, check all eight supplied totals separately for IPv4 and IPv6. Bind each number to its predicate, family and original lists. Reject a one-unit edit and a swap of unequal family totals. Invalid evidence yields no certified counts.
- [x] **C2. Connect counts to policy claims.** For valid operands and complete checked coverage, prove that zero added and removed counts characterize equal permit sets. Prove that zero violating headers characterizes a clean audit everywhere. Demonstrate equal access with a nonzero changed-winner count.
- [x] **C3. Check closed-form examples.** From empty current to permit-all candidate with empty operator lists, require the totals below for added, unauthorized and violating. Require zero for the other five fields. Check a single permit at both maximum IPv6 addresses and ports, and an ICMPv6 /128 address pair worth exactly one.
- [x] **C4. Cross-check small domains.** Enumerate small address and port windows independently in Go. Compare checked sums with direct Rattle decisions on identical normalized inputs. Cover /0, /32, /63, /64, /65, /127, /128, host bits, both port extremes and masked-out rows. Compare invalid cases separately from valid zero totals.

| Family | TCP | UDP | ICMP or ICMPv6 | All headers |
| --- | ---: | ---: | ---: | ---: |
| IPv4 | 2^96 | 2^96 | 2^64 | 2^97 + 2^64 |
| IPv6 | 2^288 | 2^288 | 2^256 | 2^289 + 2^256 |

Each transport header has two 16-bit ports. A control header has one normalized port pair. A header is counted once per fixed context, independent of traffic frequency.

## D. Qualify the public package

- [x] **D1. Start with a clean checkout client.** Extend the [consumer harness](../scripts/check_library.sh) with a client importing only `@rattle_net_acl//:rattle_net_acl`. Check bounded claims, require the intended failures from B and C, match the executable to its verdict and require an empty verdict axiom file. Preserve the 0.0.1 through 0.0.3 clients and pins.
- [x] **D2. Pin one candidate.** After D1, check packages, refs, releases and pending jobs. Record the changed inputs, free version and source commit. Package once, record the URL and trusted SHA-256, compare every member and byte with Git and reject tampering before compilation. Reuse the same bytes for every subsequent run.
- [x] **D3. Repeat from the archive.** In a fresh module without a local Core override, reproduce D1 including the negative cases and identical executable verdict. Require [Engine integration and qualification](roadmap-v0.0.19.md#d-qualify-the-version-pair) on the reviewed revision. After authorized publication, verify the download against the original pin and repeat the import.

Use `core-v0.0.4` for the proposed Core release. Preserve the historical [Engine v0.0.4](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.4). Record fixture, revision, command, expected and actual results for every item. Distinguish general proofs from executable examples and caller assumptions.
