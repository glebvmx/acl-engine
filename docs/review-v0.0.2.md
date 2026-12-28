# Evidence review of rattle_net_acl v0.0.2

[Release](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.2) · [Package source](https://github.com/glebvmx/rattle-acl-engine/commit/3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d) · [Original audit](https://github.com/glebvmx/rattle-acl-engine/blob/4eb01dd01241a8e53a712e678f8c2c4dd6a6e1f5/docs/review-v0.0.2.md) · [Go migration](https://github.com/glebvmx/rattle-acl-engine/commit/aee4e3959ac5f4d097251246086d6ac190df6892)

## Findings

The [published archive](../dist/rattle_net_acl-0.0.2.tar.gz) still contains eight files. It exports the standalone Rattle classifier, specifications and proofs. The Go verifier, network models, CLI and tests live in the repository. Consumers of the archive need only the [library toolchain](library.md).

All ten [release criteria](roadmap-v0.0.2.md) have evidence. Three rely on checked contracts or theorems and seven on tests or recorded release observations. The [42 historical checks](../ROADMAP.md) include 14 proof claims and 28 experimental checks. These counts describe the scope of the evidence. They do not imply that the entire stack is proved.

| Observation after the Go migration | Consequence |
| --- | --- |
| [Diagnostic output](../control/cmd/acl/main.go) carries `kind: diagnostic` and omits approval status. With empty policies and budget 27, analysis can finish while certification exhausts its budget. | Use the Go approval type. Treat every error, malformed result or UNKNOWN as a refusal. |
| [VerifyLive](backend.md) binds a generation and consumes a grant once, even if consumption fails. [Verify](go.md) has a reusable three-file contract. | Use the live path when a running snapshot matters. A change in packet counters alone can invalidate it. |
| The [profile](profile.md) can replay an original FAIL. Replaying the output of that replay returns UNKNOWN with `stale report` even on identical inputs. | Retain the first report. The replay path adds a fourth digest to a three-input identity. No profile report authorizes an installation. |
| [Index measurements](verification.md#comparison-with-the-linear-classifier) count visits. The [scaling matrix](scaling.md) measures policy verification. | Per-packet latency and memory comparisons remain open. |

**VERIFIED** means an AnTT contract or theorem was checked for the stated model. **TESTED** identifies a concrete observation. **PARTIAL** and **MISSING** identify work outside those claims. A file link describes the evidence and its limits.

## Release checklist

The IDs follow the [original checklist](roadmap-v0.0.2.md#release-checklist). The [release record](release-v0.0.2.md) describes the tagged tree. Current tests compare both archives to the source commits without rewriting them.

| ID | Status | Evidence and boundary |
| --- | --- | --- |
| A1 | VERIFIED | The [bounded model](../specs/Lib.antt) checks addresses, prefixes, protocol, ports, interval ordering and ICMP normalization throughout a policy. Observe the width assumptions on low-level helpers. |
| A2 | VERIFIED | [Typed contracts](../src/lib.rt), `classify_agrees` and `audit_agrees` connect representable inputs and invalid policies to the checked results. [Coverage](../checks/proofs/Coverage.antt) imports the packaged domain. |
| A3 | VERIFIED | [Domain goals](../checks/proofs/Domain.antt) exercise extrema and one-field errors. The [negative control](../scripts/verify.sh) must reject a false permit for an oversized IPv4 value. |
| B1 | TESTED | The [external client](../wire/src/main.rt) compares validity, action and original index on all three paths. A [suffix-relative index](../scripts/reject_index.rt) fails its proof. |
| B2 | TESTED | The client covers three protocols, prefix and port extrema, invalid packets, hits and misses, including a /33 hint and a UDP winner at zero. |
| B3 | TESTED | The client checks both decisions and violation flags, changes to the winning index, conflicting protection and an invalid rule in each of the five lists. |
| B4 | TESTED | The [independent Bazel module](../scripts/check_library.sh) checks the executable against its verdict and expects exit 70 for the checkout and both archives. The bounded goals apply to 0.0.2 and the checkout. |
| C1 | TESTED | The [archive test](../control/archive_test.go) checks both digests, the eight paths and the exact bytes from Git. [Provenance](release-v0.0.2.md) records the original version and inputs. |
| C2 | TESTED | The [release suite](https://github.com/glebvmx/rattle-acl-engine/blob/8571cbb0d3f9254f6b9aed574e92b6fe5546c5b0/scripts/verify.sh) covered positive and negative proofs, work limits, readback and rollback. The current consumer also rejects changed archive bytes before compilation. |
| C3 | TESTED | The [downloaded tag](roadmap-v0.0.2.md#release-evidence) matched SHA-256 `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`. The [0.0.1 installation](library.md#install-version-001) retains its own pin. |

## Historical checks

Read these rows in [roadmap order](../ROADMAP.md#checked-milestone--128-current-rules-131-proposed-rules). Each proof applies to its stated domain. Each network observation uses a disposable namespace.

| # | Status | Evidence and boundary |
| --- | --- | --- |
| 1 | TESTED | [EDGE-IN fixtures](../control/fixtures_test.go) compare 128 running rules with two 131-rule candidates. One candidate permits forbidden SSH at zero-based index 46. |
| 2 | TESTED | [Search](../control/partition.go) validates inputs before corner probes. [TestEdgeRefutation](../control/certificate_test.go) checks the cheaper refutation path. |
| 3 | VERIFIED | [Coverage](../checks/proofs/Coverage.antt) establishes ordered decisions on a leaf against the original policies, including a suffix behind a covering rule. |
| 4 | TESTED | [Scaling](scaling.md) covers four sizes and both overlap patterns. Historical process memory and Go allocation measurements use different methods. |
| 5 | TESTED | [Certificate tests](../control/certificate_test.go) and [rollback tests](../control/verify_test.go) cover PASS, isolation FAIL, budget UNKNOWN and altered input bindings. |
| 6 | VERIFIED | [PacketSets](../checks/proofs/PacketSets.antt) defines membership, intersection, union, difference, complement, inclusion and disjointness on normalized IPv4 packets. |
| 7 | VERIFIED | `meet`, `join`, `remainder`, `partition` and `complement_partition` give membership and decomposition laws. [Small-domain enumeration](../control/enumeration_test.go) tests the separate Go implementation. |
| 8 | VERIFIED | `same_access` and `both_ways` establish mutual permit inclusion. [Equivalent rewrites](../control/analysis_test.go) can change the original winning index. |
| 9 | VERIFIED | [Shadow](../checks/proofs/Shadow.antt) proves the selected rule's coverage. `removal` and `removal_index` apply to a single fully shadowed rule. |
| 10 | VERIFIED | [Loop invariants](../proofs/Invariants.antt) connect validation to the whole borrowed slice. A [mutation](../scripts/reject_mutation.rt) while borrowed must fail. |
| 11 | TESTED | The [index fixture](../control/fixtures_test.go) compares protocol and destination offsets with the linear EDGE-IN winners. |
| 12 | VERIFIED | [Indexed](../proofs/Indexed.antt) preserves validity, action and absolute index, including a miss. See [lookup evidence](#lookup-evidence) for the allocation check. |
| 13 | TESTED | [Strict parsing](../control/analysis_test.go) rejects unsupported input. A caller must exclude fragments before converting a raw packet to this domain. |
| 14 | TESTED | [Projection](../control/batch.go) and [readback tests](../control/backend_test.go) reject reordered rules, changed endpoints and verdicts. Item 40 covers the modeled lowering. |
| 15 | TESTED | [TestTraffic](../control/traffic_test.go) checks TCP, UDP and ICMP delivery and counters. The narrow deny precedes the broad permit. |
| 16 | TESTED | [Go handoff tests](../control/verify_test.go) reject malformed reports, stale snapshots and rehashed transactions. The consumer owns application and recovery. |
| 17 | TESTED | `TestLocalVerifier`, `TestStale` and `TestRejectReports` cover file snapshots, rejection diagnostics and path handling. |
| 18 | TESTED | `TestEdgeRollbackAndBudget` obtains UNKNOWN at the default budget and PASS at a higher budget on the 1,024-rule example. |
| 19 | TESTED | [TestFullSizeEquivalence](../control/certificate_test.go) compares two full-size inputs. The derived management copy still costs traversal work. |
| 20 | TESTED | The [kernel fixture](../control/kernel_test.go) verifies failed application and replacement with readback at 128 → 131 → 128 rules. |
| 21 | TESTED | The [full runner](../scripts/verify.sh) checks stable inputs, named test results, seven network cases and absence of skips or failures before writing a receipt. |
| 22 | VERIFIED | [Network](../checks/proofs/Network.antt) covers address families, transport normalization and fragment exclusion. [Generated boundaries](../control/fixtures_test.go) include all 129 IPv6 prefix lengths. |
| 23 | TESTED | [Profile tests](../control/models_test.go) check directions, interface absence, negation and unknown zones. The operator supplies the inventory. |
| 24 | VERIFIED | [Interfaces](../checks/proofs/Interfaces.antt) and [Profile](../checks/proofs/Profile.antt) cover ordered classification and the residual class. `ipv4_match` relates IPv4 matching to the reference predicate. |
| 25 | TESTED | [Network fixtures](../control/topology_test.go) exercise LAN, WAN and unlisted interfaces. A witness from the original FAIL replays. See [findings](#findings) for the second replay limitation. |
| 26 | TESTED | [Execution tests](../control/execution_test.go) exercise families, hook visibility, priorities and a caller-selected path. |
| 27 | TESTED | Jump, goto, return, fallthrough and defaults use a finite program. Invalid targets, cycles and ambiguous priorities are rejected. |
| 28 | VERIFIED | [Execution](../checks/proofs/Execution.antt) uses structural recursion. `preserves` and `same_trace` relate ordered evaluation and traces. |
| 29 | TESTED | `TestExecutionTrace` checks a later drop and trace tampering. The execution namespace checks local and forwarded packets. |
| 30 | TESTED | [Tracking tests](../control/models_test.go) check the declared observation classes and reject unsupported assumptions. |
| 31 | VERIFIED | [Tracking](../checks/proofs/Tracking.antt) proves `cover` and `across_change` over supplied observations. The kernel state transition mechanism remains trusted. |
| 32 | TESTED | [Tracking fixtures](../control/topology_test.go) compare UDP replies, unsolicited ingress and changes with live entries. |
| 33 | TESTED | [Translation](../control/translation.go) requires explicit allocations and reverse mappings. The operator supplies the set of possible choices. |
| 34 | VERIFIED | [Translation proofs](../checks/proofs/Translation.antt) check `sticky`, `inverse` and `cover` for the declared choices. |
| 35 | TESTED | [NAT tests](../control/paths_test.go) and the two translation namespaces check both target ports, isolation, incomplete mappings and reverse traffic. |
| 36 | TESTED | [Route tests](../control/paths_test.go) cover missing routes, lookup order, stale generations, ties and possible outputs. |
| 37 | VERIFIED | [Routing](../checks/proofs/Routing.antt) checks `certify_path` and `reject_path` for a submitted packet and table. This is per-query evidence. |
| 38 | TESTED | [Routing fixtures](../control/topology_test.go) exercise IPIP withdrawal, the alternate tunnel and forbidden WAN fallback. |
| 39 | TESTED | [Strict readback](../control/backend_test.go) rejects ambiguity, incomplete listings and unsupported expressions under the [IPv4 input profile](backend.md#exact-profile). |
| 40 | VERIFIED | [Backend.compose](../checks/proofs/Backend.antt) transfers preservation to the modeled old and new programs. JSON decoding and kernel behavior have separate tests. |
| 41 | TESTED | [LiveApproval](../control/backend.go) binds snapshot, generation, components, proofs and transaction. A serialized report cannot spend a grant. |
| 42 | TESTED | [Backend tests](../control/backend_test.go) cover drift, races, budgets and mutations. Kernel tests cover failed installation, readback and rollback. Continuous writer ownership across verification and commit remains a separate integration check. |

## Lookup evidence

The [typed implementation](../src/lib.rt) uses borrowed slices and fixed-size fields. The [reference](../specs/Lib.antt) consumes one rule on every miss and returns immediately on a match. The [loop invariant](../proofs/Invariants.antt) bounds the index and relates the remaining suffix to the original decision. Implicit deny returns `(true, false, None)`. Invalid input returns `(false, false, None)`. The single reference function determines the result for each finite input.

On the audited Linux x86-64 binaries, inspection of the eight emitted classifier functions in each linked client found no indirect branches, allocator calls or system calls in those bodies. Direct transfers stayed inside the library apart from the runtime overflow trap. This observation is specific to the following binaries.

| Client | SHA-256 of executable and checked verdict |
| --- | --- |
| `checks/check_acl` | `f329461fd52d140a44aca18152710fb49801acda52611e20a23e7c01250ed7fd` |
| `wire/wire_probe` | `c6a32172d1d1c85b5f9d0fc9d08fb8009373056dacd6ef27618e9d90045d6ad2` |

## Reproduce the review

Use Linux, both source commits in Git, the [pinned toolchain](verification.md#verify-locally) and unprivileged namespaces. The first command prepares the linked consumers. The second runs vet and all Go tests. The third runs the full suite. Preserve an earlier receipt before starting a new full run.

```sh
set -eu
scripts/verify.sh
ACL_REQUIRE_HISTORY=1 scripts/verify.sh --go
scripts/verify.sh --netns
sha256sum -c .work/full-e2e.sha256
sha256sum --quiet -c .work/e2e.sha256
sha256sum --quiet -c .work/proofs.sha256
for f in bazel-bin/checks/check_acl bazel-bin/wire/wire_probe
do
    cmp "$f" "$f.verdict"
    sha256sum "$f"
    objdump -d --no-show-raw-insn "$f" |
        awk '/^[[:xdigit:]]+ </ {show = /<rattle_net_acl::|<_overflow>:/} show'
done
```

The Go migration suite has 42 top-level tests across two packages. The seven required network cases are `profile`, `execution`, `tracking`, `dnat42000`, `dnat42001`, `routing` and `wire`. These test counts are independent of the roadmap rows. [TestTraffic](../control/traffic_test.go) additionally checks three permitted and three denied flows. The [child process](../control/kernel_test.go) checks the namespace identity, initial interfaces, routes and empty firewall before installing rules.

[TestProofExamples and TestCertificateBinding](../control/certificate_test.go) compare generated terms with fixtures and challenge the checker with mismatched claims, substitutions and witness changes. [TestIndependentBinding](../control/analysis_test.go) changes the candidate from a host to a subnet while retaining the original certificate and requires a binding failure. The raw input parser, projection to proof terms, checker, compiler and kernel remain trusted at their respective boundaries.

The full manifest covers the input manifest, seven proof outputs through their manifest and the Go test log. Verify its own digest against the independently saved value for the reviewed tree. A matching digest identifies the recorded bytes. It supplies neither a signature nor a production deployment guarantee.

## Next backlog

| Priority | Status | Remaining evidence |
| --- | --- | --- |
| P1 | MISSING | Publish pinned per-packet latency and memory measurements for linear, prepared and indexed paths. Include hits, misses, early deny, late permit and separate construction costs. |
| P1 | PARTIAL | Verify snapshot, single consumption, replacement, fresh readback and rollback in one continuously owned network namespace. The current roundtrip captures and installs in different namespaces. |
| P1 | PARTIAL | Test a versioned counter comparison under live traffic. Keep strict checks for handles, predicates, order, generations and structural drift. |
| P2 | PARTIAL | Make a replayed profile FAIL usable as another replay input. Preserve the original three digests and test a changed input. |
| P2 | PARTIAL | The [Go diff](../control/diff.go) checks selected witnesses against the original lists. Work, cells and retained leaves are counted. Peak simultaneous live storage still needs a separate measurement. |
| P2 | MISSING | Certify proposed batch removals against the final policy and report index remapping before recommending deletion. |

See [integration acceptance cases](roadmap-v0.0.2.md#separate-repository-work). Authentication, exclusive writes, recovery and deployment remain the consumer's responsibility.
