# Rattle ACL Core 0.0.3 roadmap

[Engine roadmap](../ROADMAP.md) · [Install Core 0.0.2](library.md#install-version-002) · [Previous core checklist](roadmap-v0.0.2.md)

[Implementation and qualification](core-v0.0.3.md) · [Install Core 0.0.3](library.md#install-version-003)

**Engine 0.0.18 adopts Core 0.0.3.** A client importing only `@rattle_net_acl//:rattle_net_acl` can classify an ordered mixed policy, explain a change in access and check IPv4 shadow evidence. Parsing, certificate search and installation remain outside the library. The [offline model](../checks/proofs/Network.antt) checks agreement with Core.

The checkboxes track implementation. D4 also requires a passing suite, independent review and CI for the exact integration revision. Use the [CI runs](https://github.com/glebvmx/rattle-acl-engine/actions/workflows/ci.yml) and the matching lab receipt to verify a particular revision. Publication is separate.

## A. Classify mixed policies in Rattle

Start with a linear classifier. Use its full decision as the reference for every optimization.

- [x] **A1. Specify the domain.** Add family-tagged headers and predicates alongside the existing IPv4 types. Define bounded AnTT entry points for packets, rules and policies. Check 32-bit and 128-bit addresses, both prefix lengths, port bounds and protocol families. Reject fragments, including atomic IPv6 fragments.
- [x] **A2. Preserve first match.** Implement the mixed-list classifier in Rattle. Validate the entire list before matching, including unreachable rules of the other family. Return validity, action and the original zero-based index. Distinguish invalid input, implicit deny and an explicit deny at index zero.
- [x] **A3. Prove compatibility.** Prove agreement with [checked classification](../specs/Lib.antt) on IPv4 inputs and with the header and predicate semantics of the offline model on their shared domain. Keep the bridge to the Engine model in the repository so the published library depends only on Rattle.
- [x] **A4. Exercise boundaries.** Check every IPv6 prefix length from 0 through 128, particularly 63, 64 and 65. Cover IPv4 /0 and /32, host bits, both address extremes, ports 0 and 65535, TCP, UDP, ICMP and ICMPv6. Reject wrong-family ICMP, inverted intervals, /33, /129 and out-of-width AnTT values.

## B. Compare access and check shadowing

For example, replacing one permit with two adjacent permits can change the winning index without changing access. A rule that never wins may still be followed by a rule whose original index matters to the caller.

- [x] **B1. Compare one packet.** Extend the five-list audit to mixed policies. Expose both decisions and distinguish added access, removed access, unchanged action with a different winner and unchanged decision. An invalid operand invalidates the comparison. Preserve all simultaneous violations, including isolation under an exception.
- [x] **B2. Check whole-policy claims.** Expose a bounded IPv4 equivalence checker for a caller-supplied coverage certificate. Prove in AnTT that acceptance implies equal permit sets over the full IPv4 domain. Check a different-access witness separately. Reject a missing region or a witness with the wrong winner. A failed certificate alone cannot establish a difference.
- [x] **B3. Check a shadow label.** Given a validated IPv4 ACL, target index and evidence, check NONE, PARTIAL or FULL against the original prefix. Require both a blocked and a winning packet for PARTIAL. For FULL check single-rule containment and joint coverage. Test overlapping denies, a one-packet gap and a target at the final index.
- [x] **B4. Check safe omission.** Prove that a fully covering prefix preserves every first winner for its protocol. Apply this independently to the five lists in [diagnostic comparison](review-v0.0.17.md). Retain the 537- and 643-unit traversal budgets on the two 128-rule examples. Test a gap at the last port and a deliberately shortened prefix. Inconclusive coverage must retain the original list.

## C. Optimize and verify the classifier

- [x] **C1. Reuse validation.** Extend the borrowed prepared-policy path to mixed lists. Validate each packet. Reject invalid policies even when a valid prefix would decide the packet. Keep the negative test for mutation while the policy is borrowed.
- [x] **C2. Index repeated queries.** Start with the existing [destination index](../proofs/Indexed.antt) and add address family to the protocol and destination-prefix key. Fall back to the full prepared list on a miss or invalid hint. Prove equality of validity, action and original index with A2 for hits and misses.
- [x] **C3. Measure the benefit.** Use the same inputs for linear, prepared and indexed lookup. Record setup work, rules examined per query and retained storage separately for 128, 256, 512 and 1,024 rules. Require fewer inspected rules for a late matching bucket and identical decisions for early hits, misses and overlaps. Publish worst cases as well as improvements.

## D. Integrate with Engine and qualify the package

- [x] **D1. Share fixtures.** Run Rattle and Go on the same normalized inputs. Compare decisions, indices, flags, witnesses and invalid cases. Include a mixed list with an IPv6 rule before the first IPv4 winner. Compare only the common packet model. Interface selectors and zones remain in the [Engine profile](profile.md).
- [x] **D2. Reduce trust in Go.** Have Go propose the IPv4 partitions and shadow evidence. Bind the original inputs, target indices and claims to the packaged checks. Reject a changed winner, omitted region or reordered rule even if the reported action stays the same. Preserve UNKNOWN on failed verification or exhausted search. Document the remaining trust in decoding, projection, the toolchain and the caller's snapshots.
- [x] **D3. Test the source checkout.** Extend the [consumer checks](../scripts/check_library.sh) with an independent 0.0.3 client using a local checkout override. Check the executable against its verdict, the bounded AnTT goals and deliberately false claims. Keep the [existing client](../wire/src/main.rt) working against both historical archives.
- [x] **D4. Qualify one candidate.** Before packaging, check version availability, existing releases and in-flight jobs. Pin the changed inputs and source commit, package once and record the archive URL and SHA-256. Verify the member list and bytes against that commit. Reject altered archives before compilation. Run the D3 client in a clean module against the pinned archive without a local Core override. Require the same proof outcomes and executable verdict as the checkout. Require independent review, exact-revision CI and [offline and full verification](verification.md#verify-locally) with the complete test manifest.

## Version and adoption order

| Step | Core | Engine |
| --- | --- | --- |
| Baseline | Keep the 0.0.2 archive and checksum available. | Keep 0.0.17 pinned to 0.0.2. |
| Candidate | Complete A through C and test the public target from a clean client. | Exercise D1–D3 against the candidate. Keep the CLI and the live IPv4 transaction boundary unchanged. |
| Adoption | Use module version `0.0.3` and proposed tag `core-v0.0.3`. Preserve the [existing v0.0.3 tag](https://github.com/glebvmx/rattle-acl-engine/tree/v0.0.3) and its [Engine checklist](roadmap-v0.0.3.md). | Align the module, local example, `CoreVersion`, archive checks, model digests and migration guide on the integration revision. Assign the next free Engine patch for changed build inputs. Run D4 before publication. |
| After authorized publication | Verify the downloaded bytes against the original pin and import them in a clean Bazel consumer. | Publish the tested Core and Engine version pair with both source revisions. Regenerate affected reports and live approvals. |

Record the input, command, revision and result for each completed item. Keep proof results separate from examples and benchmarks. A successful packet audit cannot authorize a transaction. Whole-policy IPv6 certificates, live IPv6 installation and changes to routing, NAT or connection tracking require separate work.
