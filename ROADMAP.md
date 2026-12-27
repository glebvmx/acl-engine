# Rattle ACL Engine roadmap

[Project](README.md) · [Verification guide](docs/verification.md) · [Contributing](CONTRIBUTING.md)

The version numbers below describe development targets. No release has been tagged. All 16 listed checks have evidence within the [documented scope](docs/verification.md#assurance-boundary). The Linux integration has been tested only in disposable namespaces.

## Current milestones

| Target | Scope | Status | Evidence or remaining work |
| --- | --- | --- | --- |
| v0.1.0 | IPv4 and port predicates | Checked | [CIDR and interval contracts](src/lib.rt) agree with the [mathematical model](specs/Lib.antt). |
| v0.2.0 | Ordered classifier | Checked | [Loop invariants](proofs/Invariants.antt) connect the implementation to first-match semantics, including implicit deny. |
| v0.3.0 | Packet sets | Checked | [Set laws](checks/proofs/PacketSets.antt) cover permit sets and disjoint changes. [Coverage](checks/proofs/Coverage.antt) handles split trees. |
| v0.4.0 | Semantic diff and equivalence | Checked within limits | [Access equivalence](docs/verification.md#check-access-equivalence) and [single-rule shadowing](docs/verification.md#check-one-rule-for-shadowing) have certificates. Bulk counts remain diagnostic. |
| v0.5.0 | Change verification | Checked within limits | [Certificates](checks/proofs/Certificate.antt), [counterexamples](checks/proofs/Counterexample.antt) and [input equality](checks/proofs/Input.antt) cover the normalized model. |
| v0.6.0 | Optimized classifier | Checked | [Shared validation and indexed lookups](docs/verification.md#indexed-lookups) preserve the full decision. [AnTT proof](proofs/Indexed.antt) and [EDGE-IN comparison](scripts/index_fixture.py). |
| v0.7.0 | Control-plane integration | Checked within limits | [Go adapter and isolated rollback](docs/linux.md#go-control-plane) cover the supported IPv4 table. Production integration remains outside this library. |

## Checked milestone · 128 current rules, 131 proposed rules

[Reproduce the EDGE-IN cases and inspect the measurements](docs/scaling.md). Both candidates differ at one rule. The verifier checks all five policy inputs in either case. Larger examples can still exhaust the work budget.

- [x] Add a deterministic pair of 128/131-rule fixtures. One must preserve management and isolation. The other must open TCP port 22 from a forbidden source.
- [x] Separate the cost of checking one violation from the cost of covering the entire packet domain. Both paths must validate all input ACLs.
- [x] Reduce unnecessary splits. Require a proof that pruning preserves the relevant ordered decisions.
- [x] Record elapsed time, peak memory, rule count, leaf count and proof size for 128, 256, 512 and 1,024 rules. Include overlapping and disjoint policies.
- [x] Obtain checked PASS and FAIL for the two reference cases. Require UNKNOWN under a deliberately insufficient budget and reject a changed input with the old certificate.

## Proof work

### Packet sets and semantic diff

- [x] Define intersection, difference, union, complement, inclusion and disjointness over the modeled packet universe.
- [x] Prove membership and coverage for each operation. Prove pairwise disjointness for representations that require it.
- [x] Certify changes in both directions. Two ACLs are equivalent for access when neither introduces new permits relative to the other.
- [x] Prove full and partial shadowing under first-match semantics. For rule removal, certify permit-set equivalence and describe any change to reported rule indices.

### Classification

- [x] Validate a policy once and bind the validated representation to immutable rules.
- [x] Evaluate protocol and prefix indexing against the linear reference.
- [x] Require the optimized path to return the same validity, permit decision and original rule index. Retain allocation-free packet classification.

## Linux and control-plane boundary

- [x] Specify the supported stateless IPv4 subset. Reject unsupported semantics before normalization, including fragments and stateful conditions.
- [x] Translate the checked policy into that nftables subset and independently compare the resulting semantics with the original ACL. Mutating a prefix, port endpoint, order or default verdict must invalidate the result.
- [x] Extend the [isolated network tests](scripts/netns.py) to TCP, ICMP, overlapping prefixes, management preservation and isolation. Keep generated rules inside disposable namespaces.
- [x] Define a Go-facing verification result that identifies the current policy, candidate, operator inputs and exact ruleset. Reject stale results, malformed responses, FAIL and UNKNOWN. Test atomic application and rollback in isolation.

A checked ACL alone cannot certify end-to-end network reachability. Routing, NAT, connection tracking, VLAN identity and other rulesets require separate models or explicit exclusions.
