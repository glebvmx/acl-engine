# Rattle ACL Engine roadmap

[Project](README.md) · [Verification guide](docs/verification.md) · [Contributing](CONTRIBUTING.md)

## Next versions

The [ACL audit](docs/rfc-audit.md) found two input differences and gaps in the evidence for protocol selection, model digests and Linux fragment handling. These checklists are proposals. Check an item only after recording the corresponding proof, test or observation.

| Proposed version | Deliverable | Acceptance example |
| --- | --- | --- |
| [Core 0.0.5 · 15 items](docs/core-roadmap-v0.0.5.md) | Make family and protocol selection reproducible for every protocol number | An IPv4 deny cannot capture a mapped IPv6 destination. [Rule 1 wins](docs/core-roadmap-v0.0.5.md#mapped-address-example). |
| [Engine 0.0.20 · 15 items](docs/roadmap-v0.0.20.md) | Align offline IPv4 measurements, check report dependencies independently and observe fragment handling on Linux | A reassembled UDP datagram can reach the input rule. [Record what each hook saw](docs/roadmap-v0.0.20.md#c-observe-the-ipv4-input-path). |

## Current candidates

The two candidate versions address one question. How many IPv4 and IPv6 headers gain access, lose access or violate policy on each interface pair?

| Version | Deliverable | Acceptance example |
| --- | --- | --- |
| [Core 0.0.4 · 15 items](docs/core-roadmap-v0.0.4.md) | Public AnTT proofs of exact counts for mixed policies | One unrestricted IPv6 TCP permit covers 2^288 headers. |
| [Engine 0.0.19 · 15 items](docs/roadmap-v0.0.19.md) | Offline `profile-measure` and reproducible reports | [One WAN permit](docs/roadmap-v0.0.19.md#proposed-acceptance-example) breaks isolation even with an exception. |

The [Core candidate](docs/core-v0.0.4.md) includes six-root certificates and a proof connecting interface guards to Core decisions. The [Engine measurement guide](docs/profile-measure.md) shows how to reproduce a complete report. The live IPv4 boundary is unchanged.

## Audit follow-up

The [30 checks](docs/RFC.md) and [reproduction notes](docs/rfc-audit.md) map to the following acceptance criteria. The current candidates retain their existing input formats.

| Priority | Target | Acceptance check |
| --- | --- | --- |
| P2 · E01–E02 | [Engine A](docs/roadmap-v0.0.20.md#a-align-offline-ipv4-inputs) | Agree on `/08`, `/032`, `-0` and 65536 while preserving the live parser boundary. |
| P2 · E10–E11 | [Engine C](docs/roadmap-v0.0.20.md#c-observe-the-ipv4-input-path) | Distinguish pre-hook loss, visible fragments, incomplete headers and delivery after reassembly. |
| P2 · C04–C05 | [Core A–C](docs/core-roadmap-v0.0.5.md#a-specify-the-accepted-domain) | Keep the 512 family and protocol pairs and mapped-address comparisons in the required suite. |
| P2 · E13 | [Engine B](docs/roadmap-v0.0.20.md#b-check-report-dependencies-independently) | Omit or corrupt each of eight model digests and require refusal before proof construction. |
| P3 · C10–C12, E15 | [Core D](docs/core-roadmap-v0.0.5.md#d-qualify-the-core) and [Engine D](docs/roadmap-v0.0.20.md#d-qualify-the-version-pair) | Keep separate examples of invalid Core input, offline UNKNOWN and a visible fragment dropped by the IPv4 guard. |

## Version history

[**Engine 0.0.18 and Core 0.0.3**](docs/core-roadmap-v0.0.3.md) add a dual-stack classifier, a family-aware index and packaged IPv4 coverage and shadow proofs. See the [checks and lookup costs](docs/core-v0.0.3.md).

[**Engine 0.0.17**](docs/roadmap-v0.0.17.md) · [Evidence and limits](docs/review-v0.0.17.md). Diagnostic comparison skips unreachable cuts in all five IPv4 lists. Two 128-rule examples that exhausted ten million units now take 537 and 643 units.

[**Engine 0.0.16**](docs/roadmap-v0.0.16.md) · [Evidence and limits](docs/review-v0.0.16.md). Shadow analysis can skip hidden rules after checking three or four fields together. AnTT checks the full ranked route table. Consuming an approval now includes a second read of the live inputs.

[**Engine 0.0.15**](docs/roadmap-v0.0.15.md) · [Evidence and limits](docs/review-v0.0.15.md). Shadow checks cover all six pairs of TCP and UDP fields. AnTT checks explicit chain schedules and branches. Live verification rereads its inputs after proof checking.

[**Engine 0.0.14**](docs/roadmap-v0.0.14.md) · [Evidence and limits](docs/review-v0.0.14.md). Shadow analysis can combine an address range with a port range. AnTT checks ordered packet predicates. Live approvals cover both recheck source files.

[**Engine 0.0.13**](docs/roadmap-v0.0.13.md) · [Evidence and limits](docs/review-v0.0.13.md). Shadow analysis recognizes complete source or destination CIDR coverage. AnTT checks ordered directions and interface selectors. Live grants track checkout identity.

[**Engine 0.0.12**](docs/roadmap-v0.0.12.md) · [Evidence and limits](docs/review-v0.0.12.md). Shadow analysis handles overlapping port ranges in any order. Proofs check interface and zone assignments against the operator input. Live approvals also track the project's Bazel and Go module files.

[**Engine 0.0.11**](docs/roadmap-v0.0.11.md) · [Evidence and limits](docs/review-v0.0.11.md). The shadow sweep recognizes two complementary port ranges. Routing checks the submitted packet against the query. Forwarding checks active ingress on both legs. Approvals require proof files with a single name.

[**Engine 0.0.10**](docs/roadmap-v0.0.10.md) · [Evidence and limits](docs/review-v0.0.10.md). Shadow analysis skips cuts that cannot change the winner after a rule covers an entire protocol. The engine checks query fields and active next hops against separate projections. Recovery and test evidence have stricter checks.

[**Engine 0.0.9**](docs/roadmap-v0.0.9.md) · [Evidence and limits](docs/review-v0.0.9.md). The engine can prove that several earlier rules jointly cover a later one. It also checks the order and contents of declared translations and all reasons for rejecting a witness packet. The nine bounded milestones retain their scope.

[**Engine 0.0.8**](docs/roadmap-v0.0.8.md) · [Evidence and limits](docs/review-v0.0.8.md). The 15 checks cover mixed-prefix shadow proofs, route selection against the original table and [backend report verification](docs/backend.md#recheck-a-backend-report). The nine bounded milestones retain their scope.

[**Engine 0.0.7**](docs/release-v0.0.7.md) · [15 verification criteria](docs/roadmap-v0.0.7.md) · [Evidence and limits](docs/review-v0.0.7.md). The engine groups proofs for nested IPv4 rules, checks the shared specification on every report recheck and identifies rejected backend attempts. The nine bounded milestones retain their scope.

[**Engine 0.0.6**](docs/roadmap-v0.0.6.md) · [Evidence and limits](docs/review-v0.0.6.md). The 15 checks cover grouped shadow proofs, analytical report identity, interrupted checkpoint creation and the nine bounded milestones.

[**Engine 0.0.5**](docs/release-v0.0.5.md) · [15 verification criteria](docs/roadmap-v0.0.5.md) · [Evidence and remaining limits](docs/review-v0.0.5.md). The nine milestones marked *Checked within limits* retain their scope.

Engine 0.0.5 adds [whole-ACL shadow checks](docs/go.md#check-every-rule), more [report comparisons](docs/go.md#recheck-a-report) and [versioned verification reports](docs/go.md#verification-reports). [Engine 0.0.4](docs/release-v0.0.4.md) added checked IPv4 measurements, report verification, tracked forwarding and recovery checks to [Engine 0.0.3](docs/release-v0.0.3.md). Engine 0.0.3 through 0.0.17 used [Core 0.0.2](docs/library.md#install-version-002). Repository checklists and development milestones have their own numbering.

**Core releases** · [0.0.3](https://github.com/glebvmx/rattle-acl-engine/releases/tag/core-v0.0.3) · [v0.0.2](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.2) · [Release checklist and evidence](docs/roadmap-v0.0.2.md) · [v0.0.1 review](docs/review-v0.0.1.md)

**Repository checks** · [v0.0.3 roadmap](docs/roadmap-v0.0.3.md) · [v0.0.3 verification review](docs/review-v0.0.3.md)

**Gateway readiness** · [v0.0.4 roadmap](docs/roadmap-v0.0.4.md) · [Verification review](docs/review-v0.0.4.md) · [Operator guide](docs/gateway.md)

The engine supports [live counter changes](docs/backend.md#optional-counter-comparison), [batch removal checks](docs/go.md#batch-removal), [repeated replay](docs/profile.md) and [peak storage measurements](docs/scaling.md#peak-partition-storage). The engine can change independently of the published library.

Version 0.0.2 adds bounded IPv4 entry points for direct AnTT consumers and tests the installed library. The [earlier integration criteria](docs/roadmap-v0.0.2.md#separate-repository-work) cover the optional verifier and adapters.

The [v0.0.2 evidence review](docs/review-v0.0.2.md) maps the 42 historical checks and ten release criteria to proofs and experiments. The checkboxes below record the original milestone decisions. Use the review for limitations, unresolved measurements and the [original backlog](docs/review-v0.0.2.md#next-backlog). No new package version is assigned here.

The first 16 checks cover the [stateless IPv4 model](docs/verification.md#assurance-boundary). A check mark requires evidence in this repository. Linux tests run in disposable namespaces.

## Go migration

The [post-migration review](docs/review-v0.0.2.md#findings) records the checked behavior of the repository tools and [the original findings](docs/review-v0.0.2.md#next-backlog). Historical milestones include both theorem checks and experiments. The [lookup measurements](docs/verification.md#lookup-measurements) and [single-writer test](docs/backend.md#contract-for-an-external-writer) cover fixed inputs in isolation. Counter drift invalidates the default v1 approval. The opt-in v2 path checks both complete listings and accepts only monotone counter changes.

The [Go control plane](docs/go.md) handles policy comparison, proof generation, input binding and local AnTT checks. The [extended models](docs/go.md#extended-models), single-rule shadow proofs, generation-bound approvals, fixtures, archive checks and isolated network tests all run in Go. The [full suite](scripts/verify.sh) checks both original archives and requires every network scenario to pass. Release tags and the eight-file library are unchanged.

## Current milestones

| Target | Scope | Status | Evidence or remaining work |
| --- | --- | --- | --- |
| v0.1.0 | IPv4 and port predicates | Checked | [CIDR and interval contracts](src/lib.rt) agree with the [mathematical model](specs/Lib.antt). |
| v0.2.0 | Ordered classifier | Checked | [Loop invariants](proofs/Invariants.antt) connect the implementation to first-match semantics, including implicit deny. |
| v0.3.0 | Packet sets | Checked | [Set laws](specs/PacketSets.antt) cover permit sets and disjoint changes. [Coverage](specs/Coverage.antt) handles split trees. |
| v0.4.0 | Semantic diff and equivalence | Checked within limits | [Access equivalence](docs/verification.md#check-access-equivalence) and [whole-policy shadowing](docs/go.md#check-every-rule) have certificates. [Checked IPv4 volumes](docs/go.md#checked-volumes) distinguish a changed winner from changed access. |
| v0.5.0 | Change verification | Checked within limits | [Certificates](checks/proofs/Certificate.antt), [counterexamples](checks/proofs/Counterexample.antt) and [input equality](checks/proofs/Input.antt) cover the normalized model. [Recheck](docs/go.md#recheck-a-report) verifies saved decisions and the union of violating packets. |
| v0.6.0 | Optimized classifier | Checked | [Shared validation and indexed lookups](docs/verification.md#indexed-lookups) preserve the full decision. [AnTT proof](proofs/Indexed.antt) and [EDGE-IN comparison](control/fixtures_test.go). |
| v0.7.0 | Control-plane integration | Checked within limits | [Go adapter and isolated rollback](docs/linux.md#go-control-plane) cover the supported IPv4 table. [Recovery checks](docs/backend.md#uncertain-transaction-outcomes) validate the rollback batch before submission and after a lost response. The [consumer test](control/consumer_test.go) kills the writer before confirmation and restores access from a separate supervisor. |
| v0.7.1 | Verification hardening | Checked | [Snapshot and rollback tests](control/verify_test.go), [full-size equivalence](control/certificate_test.go) and [measurements](docs/scaling.md). |
| v0.8.0 | Extended packet model | Checked within limits | [Dual-stack proofs, replay and interface tests](docs/profile.md) cover stateless decisions. [ACL compilation](docs/execution.md#compile-a-dual-stack-acl) preserves the winning index and verdict. Live integration remains outside this profile. |
| v0.9.0 | nftables execution model | Checked within limits | [Hook semantics, checked traces and router tests](docs/execution.md) cover finite filter programs. A generated ACL chain is checked against every source entry. |
| v0.10.0 | Stateful verification | Checked within limits | [Observation coverage and session continuity](docs/tracking.md) include asymmetric replies and filter changes on established UDP and TCP connections in isolation. |
| v0.11.0 | NAT verification | Checked within limits | [Fixed IPv4 bindings, reverse proofs and namespace tests](docs/translation.md) cover distinct DNAT outputs and asymmetric reply paths. |
| v0.12.0 | Routing-aware verification | Checked within limits | [Route coverage, IPIP withdrawal and fallback](docs/routing.md) use independently pinned route generations. Each forwarding choice checks both route outputs. |
| v1.0.0 | Verified nftables backend | Checked within limits | [Standalone library](docs/library.md) and [versioned IPv4 input backend](docs/backend.md) with composed proofs, snapshot binding, single-use approvals and [recovery after a virtual power cut](docs/backend.md#recovery-tests). |

[Tracked forwarding](docs/forwarding.md) connects the v0.10.0 through v0.12.0 models. It checks the header at FORWARD, the route in both directions and the three data observations for each declared translation. This offline proof issues no transaction.

The six extended models, IPv4 decisions and IPv4 measurements support [full report comparison](docs/go.md#recheck-a-report). Rechecks read each input again after the proof to detect drift. The [recovery journal](docs/backend.md#uncertain-transaction-outcomes) rejects duplicate or missing checkpoint fields. See the [evidence matrix](docs/roadmap-evidence.md) for the nine bounded milestones, executable regressions and the work that requires a consuming system.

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
- [x] Extend the [isolated network tests](control/traffic_test.go) to TCP, ICMP, overlapping prefixes, management preservation and isolation. Keep generated rules inside disposable namespaces.
- [x] Define a Go-facing verification result that identifies the current policy, candidate, operator inputs and exact ruleset. Reject stale results, malformed responses, FAIL and UNKNOWN. Test atomic application and rollback in isolation.

A checked ACL alone cannot certify end-to-end network reachability. Routing, NAT, connection tracking, VLAN identity and other rulesets require separate models or explicit exclusions.

## Acceptance criteria through v1.0.0

For each extension, publish the model, AnTT claims and limits, a working verifier, positive and negative fixtures and reproducible checks in `scripts/verify.sh --netns`. Test supported Linux behavior in an isolated namespace. Reject unsupported input and return UNKNOWN when evidence is incomplete, ambiguous or exceeds the budget. Only a checked PASS for the exact profile and snapshots may yield a transaction. Preserve the existing IPv4 API and keep the original 16 regression checks.

### v0.7.1 · Verification hardening

- [x] Bind PASS and FAIL to one immutable snapshot of all three inputs. Reject mismatched diagnostics and test paths containing symlinks and parent components.
- [x] Expose an operator-selected, bounded Go work budget. Exercise a default UNKNOWN and an explicit PASS on the 1,024-rule fixture.
- [x] Check equivalence of two full-size ACLs without charging a derived management copy against the operator input cap. Retain traversal and validation limits.
- [x] Exercise the approved Go batch against 128 running rules, reject a broken replacement, read back 131 rules and restore all 128 in isolation.
- [x] Refresh the scaling evidence, document the single E2E command and test that skipped or incomplete verification cannot count as success.

### v0.8.0 · Extended packet model

- [x] Specify dual-stack packet and rule domains, including IPv6 prefixes /0 through /128, transport bounds, ICMP families and explicit fragment handling.
- [x] Bind interface identifiers, zones and direction to a complete operator snapshot. Define absent interfaces, unmatched interfaces and negated predicates.
- [x] Prove ordered classification and coverage over disjoint address and interface classes, including the residual class. Check projection against the IPv4 reference.
- [x] Check LAN and WAN packets with identical addresses and ports, IPv6 boundaries, unknown zones and invalid combinations. Return a replayable witness with the relevant context.

### v0.9.0 · nftables execution model

- [x] Model ip, ip6 and inet families, prerouting, input, forward, output and postrouting, including the selected path and base-chain priority.
- [x] Define accept and drop defaults, rule fallthrough, jump, goto and return. Reject unresolved targets, cycles and ambiguous order.
- [x] Prove evaluation terminates and preserves order and verdicts across chains. Include a later drop after an earlier base-chain accept.
- [x] Differentially test local and forwarded packets in namespaces and certify a counterexample with a hook, chain and rule trace.

### v0.10.0 · Stateful verification

- [x] Model new, established, related and invalid states, original and reply directions, and declared assumptions about connection tracking.
- [x] Prove transition coverage and check invariants for new and existing flows across a policy change. Reject unsupported helpers and missing state assumptions.
- [x] Exercise allowed replies, unsolicited ingress and policy changes with established sessions in an isolated kernel and compare traces.

### v0.11.0 · NAT verification

- [x] Model DNAT, SNAT, masquerade and redirect with original and translated tuples, first-packet binding, DNAT status and reverse mapping.
- [x] Prove invariants across supported rewrites and all allowed allocation choices. Treat missing mappings and unsupported rewrite combinations as UNKNOWN.
- [x] Check port redirection, source translation, reverse traffic and isolation after translation against namespace fixtures.

### v0.12.0 · Routing-aware verification

- [x] Define the route snapshot, lookup order, local delivery, forwarding, tunnel and WAN egress, including missing routes and unresolved ties.
- [x] Prove path coverage and isolation across supported route choices and reject stale or incomplete routing evidence.
- [x] Test tunnel failure, forbidden WAN fallback and permitted alternate routes. Return the route and interface decisions in a violating trace.

### v1.0.0 · Verified nftables backend

- [x] Publish a versioned supported profile and explicit exclusions. Reject lossy imports, unsupported expressions and ambiguous live state before approval.
- [x] Prove semantic correspondence between the composed model and the supported transaction representation. Independently decode emitted commands and kernel readback.
- [x] Bind model, profile, toolchain, operator inputs, running state, candidate, transaction and proofs to one result. Reject stale, replayed or incomplete evidence.
- [x] Run the end-to-end matrix with mutation, budget exhaustion, drift, atomic replacement, failed application and rollback. Document the trusted boundary and measured limits.

The [five recovery checks](docs/backend.md#recovery-tests) exercise the consuming API, writer death, interrupted rollback, independent TCP reachability and a cold boot from a private ext4 disk. Writer and guest interruptions cover five points from file sync through readback. The peer checks both the protected and removed TCP services. They cover the supported IPv4 input table on the test system. A deployment must still validate its own management service, writer and storage.

The consuming control plane owns operator authentication, live snapshots, exclusive commit, recovery and the agent interface. The library supplies checked decisions and diagnostics. A profile covers only the semantics it declares.
