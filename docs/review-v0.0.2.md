# Evidence review of rattle_net_acl v0.0.2

[Release](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.2) · [Package source](https://github.com/glebvmx/rattle-acl-engine/commit/3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d) · [Release tree](https://github.com/glebvmx/rattle-acl-engine/tree/8571cbb0d3f9254f6b9aed574e92b6fe5546c5b0) · [Reviewed checkout](https://github.com/glebvmx/rattle-acl-engine/tree/ed634fff7c792100d9b980aa4f9a9e4f512cf436)

## Findings

The eight-file IPv4 library met the [ten patch criteria](roadmap-v0.0.2.md). The historical milestones also cover tools that are absent from the library archive. Their evidence ranges from checked theorems about normalized inputs to observations of particular kernel configurations.

| Priority | Observation | Disposition |
| --- | --- | --- |
| High | The [previous assurance statement](https://github.com/glebvmx/rattle-acl-engine/blob/ed634fff7c792100d9b980aa4f9a9e4f512cf436/docs/verification.md#assurance-boundary) still said there was no release. | Corrected the guide and separated the shipped classifier, optional checker and live adapter in the README. |
| High | The [index comparison](verification.md#comparison-with-the-linear-classifier) counts visits. [Scaling](scaling.md) measures certificate checking. Neither measures per-packet latency or working memory of the lookup variants. | Open. No speedup or memory ratio is established. |
| High | With empty policies, empty constraints and budget 27, the diagnostic returned PASS while the checker returned UNKNOWN. | Reproduced the [two commands](review-v0.0.1.md#r3-a-diagnostic-pass-can-coincide-with-an-unproved-change). Documented distinct meanings. Any consumer using status alone still needs a typed evidence check. |
| Medium | The [Go handoff](../control/verify.go) is reusable. The [snapshot backend](backend.md) consumes its approval once and rejects even counter-only drift. | Separate contracts. Check live state under a single writer. Keep the strict snapshot check until an alternative is validated. |
| Medium | On the release tag, cleanup could fail after a fresh consumer passed. | Fixed only in the [subsequent repository commit](https://github.com/glebvmx/rattle-acl-engine/commit/ed634fff7c792100d9b980aa4f9a9e4f512cf436). The repeated import checked the verdict, exit 70 and removal of the temporary tree. |

**Reading the tables.** VERIFIED means an AnTT contract or theorem was checked under its stated assumptions. TESTED denotes a reproducible observation, including archive and kernel checks. PARTIAL means a narrower property is supported. MISSING denotes an outstanding deliverable. An implementation link identifies what was inspected. A proof about a model does not certify its parser, compiler, OS or deployment.

## Release checklist

The labels below are the exact IDs from the [patch checklist](roadmap-v0.0.2.md). Run the [full suite](#reproduce-the-review) for the linked regression cases.

| ID | Status | Implementation, proof or test and result |
| --- | --- | --- |
| A1 | VERIFIED | [Width predicates and validators](../specs/Lib.antt) check both addresses, protocols, prefix lengths, packet ports, rule endpoints and normalization. The low-level predicates still assume machine widths. |
| A2 | VERIFIED | [Contracts](../src/lib.rt) check both semantics. `classify_agrees` and `audit_agrees` preserve full results on representable records, including malformed policies. [Coverage](../checks/proofs/Coverage.antt) imports the same packet domain. |
| A3 | VERIFIED | [Domain goals](../checks/proofs/Domain.antt) cover extrema and the oversized permit. The negative `false_permit` goal failed with `Path Bool false true`. |
| B1 | TESTED | [Consumer](../wire/src/main.rt) checks validity, permit and exact optional index for all three paths. [Suffix-relative index](../scripts/reject_index.rt) failed as intended. |
| B2 | TESTED | The consumer covers protocol and port boundaries, /0 and /32, misses, invalid ICMP and /33 hints with both matching and different protocols. |
| B3 | TESTED | [Audit cases](../wire/src/main.rt) include five individually malformed lists, combined violations, an exception that still violates isolation and a clean change from winner 0 to 1. |
| B4 | TESTED | [Independent module](../scripts/check_library.sh) checked executable verdicts against both archives and the working tree. The 0.0.2 archive and checkout additionally checked the bounded AnTT goals. |
| C1 | TESTED | [Archive comparison](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/check_archive.py) matched eight files and Git provenance. Missing, extra, repeated and changed entries were rejected in isolated checks. |
| C2 | TESTED | [Release procedure](release-v0.0.2.md) and [suite](../scripts/verify.sh) covered changed bytes, checked outcomes, constrained budgets, kernel readback and rollback. |
| C3 | TESTED | Downloaded tag bytes matched SHA-256 `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`. [Earlier installation](library.md#install-version-001) and its pin remain available. |

## Historical checks

Numbers follow the 42 checked lines of the [reviewed roadmap](https://github.com/glebvmx/rattle-acl-engine/blob/ed634fff7c792100d9b980aa4f9a9e4f512cf436/ROADMAP.md) in order. The proof names refer to modules under [checks/proofs](../checks/proofs). The commands below run the fixtures with the exception of the separately documented measurement matrix.

| # | Status | Claim, check and qualification |
| --- | --- | --- |
| 1 | TESTED | [EDGE-IN generator](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/scale.py) and `test_edge_in` compare 128 rules to two 131-rule candidates. Rule 46 distinguishes the isolation outcomes. |
| 2 | TESTED | [Certificate search](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/certificate.py) validates every list before probing. The reduced budget still permits a checked failure. |
| 3 | VERIFIED | [Coverage](../checks/proofs/Coverage.antt) checks ordered decisions over the original policies. A proposed pruned leaf needs proof even when an early rule covers it. See `test_shadowed_suffix_needs_no_cut`. |
| 4 | TESTED | [Recorded matrix](scaling.md#measurement-protocol) covers both shapes and four sizes. The review inspected those historical verifier measurements. |
| 5 | TESTED | [Certificate tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_certificates.py) cover PASS, isolation FAIL, budget UNKNOWN and mismatched documents. |
| 6 | VERIFIED | [PacketSets](../checks/proofs/PacketSets.antt) defines predicates for set operations, inclusion and disjointness. |
| 7 | VERIFIED | `meet`, `join`, `remainder`, `partition` and `complement_partition` give membership and decomposition laws. [Small-domain enumeration](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_acl_diff.py) tests the separate Python traversal. |
| 8 | VERIFIED | `same_access` and `both_ways` establish mutual permit inclusion. The example split preserves access and can change indices. |
| 9 | VERIFIED | [Shadow](../checks/proofs/Shadow.antt) checks a selected rule. `removal` and `removal_index` justify deletion and suffix renumbering for FULL only. Bulk labels are diagnostic. |
| 10 | VERIFIED | [Validation invariant](../proofs/Invariants.antt) relates the iterator and whole list. A [borrowed mutation](../scripts/reject_mutation.rt) failed at assignment. |
| 11 | TESTED | [Index fixture](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/index_fixture.py) checks the protocol and destination offsets against the same EDGE-IN winners. |
| 12 | VERIFIED | [Indexed proof](../proofs/Indexed.antt) preserves the whole decision including implicit deny. Allocation evidence is separately scoped [below](#lookup-evidence). |
| 13 | TESTED | [Input tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_acl_diff.py) and [translation tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_nft.py) reject unsupported fields. A caller with raw packets must exclude fragments before normalization. |
| 14 | TESTED | [Independent decode and mutation tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_nft.py) exercise order, predicates and defaults. The formal lowering in item 40 covers the restricted backend. |
| 15 | TESTED | [Namespace tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/netns.py) observe UDP counters, TCP connections and ICMP replies under ordered rules. |
| 16 | TESTED | [Go tests](../control/verify_test.go) reject malformed reports, stale files and altered batches and check rollback. The caller owns application. |
| 17 | TESTED | `TestLocalVerifier`, `TestStale` and `TestRejectReports` cover input snapshots, paths and rejection diagnostics under the [Go contract](linux.md#go-control-plane). |
| 18 | TESTED | `TestEdgeRollbackAndBudget` exercises a larger explicit budget and a default inconclusive result. |
| 19 | TESTED | `test_full_size_equivalence` compares two 1,024-rule inputs under a bounded work budget. |
| 20 | TESTED | The [Go integration tests](../control/verify_test.go) check failed replacement, 128 to 131 rules and restoration of the original table. |
| 21 | TESTED | [Scaling protocol](scaling.md) and [test runner](../scripts/verify.sh) require both live Go tests and stable tree digests before producing the full receipt. |
| 22 | VERIFIED | [Network](../checks/proofs/Network.antt) checks address families, port normalization and fragment exclusion. The [generated boundaries](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/network_fixture.py) cover /0 through /128. |
| 23 | TESTED | [Profile tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_profile.py) reject incomplete inventories and check negation and absence. Correct operator inventory is an assumption. |
| 24 | VERIFIED | [Interfaces](../checks/proofs/Interfaces.antt) and [Profile](../checks/proofs/Profile.antt) cover the residual class and ordered decisions. `ipv4_match` connects the IPv4 predicate. |
| 25 | TESTED | [Dual-stack fixtures](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/profile_netns.py) compare LAN, WAN and an unlisted interface. The profile suite also checks malformed combinations and replay. |
| 26 | TESTED | [Hook tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_execution.py) exercise family, visibility, priorities and selected path. The caller supplies the path. |
| 27 | TESTED | Jump, goto, return, fallthrough and default decisions use the [finite program](execution.md). Unreachable errors, cycles and ambiguous priorities must be rejected. |
| 28 | VERIFIED | [Execution](../checks/proofs/Execution.antt) uses structural recursion. `preserves` and `same_trace` relate the ordered evaluations and traces. |
| 29 | TESTED | [Router tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/execution_netns.py) check local and forwarded traffic. `test_checked_late_drop_and_trace_integrity` checks later rejection and a changed trace. |
| 30 | TESTED | [Tracking tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_tracking.py) exercise the six declared observation classes and reject unsupported assumptions. |
| 31 | VERIFIED | [Tracking](../checks/proofs/Tracking.antt) proves `cover` and `across_change` over declared observations. State observation and the kernel transition mechanism remain trusted. |
| 32 | TESTED | [Connection fixtures](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/tracking_netns.py) exercise UDP replies, unsolicited ingress and a change with live entries. |
| 33 | TESTED | [Translation model](translation.md) requires explicit first-packet allocations. Dynamic discovery of possible allocations lies outside this input model. |
| 34 | VERIFIED | [Translation](../checks/proofs/Translation.antt) checks `sticky`, `inverse` and `cover` for the submitted choices. The operator must supply an exhaustive set. |
| 35 | TESTED | [Translation fixtures](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/translation_netns.py) exercise both target ports and reverse traffic. [Tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_translation.py) cover isolation and incomplete mappings. |
| 36 | TESTED | [Route tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_routing.py) cover local delivery, missing routes, stale generations, ties and multiple outputs. |
| 37 | VERIFIED | [Routing](../checks/proofs/Routing.antt) checks `certify_path` and `reject_path` for a submitted packet and pinned table. This is per-query evidence. |
| 38 | TESTED | [Tunnel tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/routing_netns.py) observe primary, alternate and forbidden WAN fallback paths following withdrawal. |
| 39 | TESTED | The [IPv4 input profile](backend.md#exact-profile) rejects lossy listings, extra expressions and ambiguity in [backend tests](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/test_backend.py). |
| 40 | VERIFIED | [Backend.compose](../checks/proofs/Backend.antt) transfers invariant preservation to the modeled executions. Independent JSON decoding and kernel readback are tested separately. |
| 41 | TESTED | [Backend](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/backend.py) checks snapshot, generation, components, proof and transaction digests on single-use consumption. A serialized report grants no authority. |
| 42 | TESTED | [Replacement and rollback](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/backend_netns.py) and the backend suite cover mutations, drift, insufficient work, failed batches, readback and recovery in isolated namespaces. |

## Lookup evidence

The [typed implementation](../src/lib.rt) uses fixed-size fields and borrowed slices. The recursive `first` consumes one rule per miss and returns the current index on a hit. The [loop invariant](../proofs/Invariants.antt) relates the remaining suffix to the original decision and bounds the index. A valid input with no winner returns `(true, false, None)`. Invalid input returns `(false, false, None)`. Determinism follows from evaluation against a single pure reference function. Totality and bounds apply to the finite typed input model.

On the audited Linux x86-64 build, both linked test clients matched their checked verdicts. A disassembly review of the eight emitted `rattle_net_acl::` functions in each client found no indirect branches, allocator calls or system calls in these bodies. Direct transfers stayed inside the library except for the runtime overflow trap (`int3`, `ud2`). This is **TESTED** evidence for two binaries. It does not measure heap usage, stack depth or latency, and cannot establish an arbitrary toolchain's behavior.

| Client | Observed SHA-256 |
| --- | --- |
| `checks/check_acl` | `f329461fd52d140a44aca18152710fb49801acda52611e20a23e7c01250ed7fd` |
| `wire/wire_probe` | `c6a32172d1d1c85b5f9d0fc9d08fb8009373056dacd6ef27618e9d90045d6ad2` |

## Reproduce the review

The commands below refer to the [historical checkout](https://github.com/glebvmx/rattle-acl-engine/tree/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5). For current commands see [Go verification](go.md#verification).

Use the [pinned environment](verification.md#verify-locally) in a Linux checkout. The full suite uses disposable namespaces. For the two installed clients, follow [release verification](release-v0.0.2.md) and [0.0.1 installation](library.md#install-version-001).

```sh
(cd dist && sha256sum -c rattle_net_acl-0.0.1.tar.gz.sha256 && sha256sum -c rattle_net_acl-0.0.2.tar.gz.sha256)
python3 -IB scripts/check_archive.py dist/rattle_net_acl-0.0.2.tar.gz 3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d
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

The reviewed suite passed 67 Python tests and eight Go tests, Go vet, linked verdict checks, negative proofs and namespace scenarios. The [standalone example](../README.md#use-the-library) returned zero. The [operator examples](verification.md#check-a-change-with-antt) returned PASS and FAIL. The [split and removal comparisons](verification.md#check-access-equivalence) returned EQUIVALENT and DIFFERENT. In the wider HTTPS example, the witness was TCP from `198.51.100.0:0` to `192.0.2.0:443`, from implicit deny to permit at index 0. Changing the diagnostic budget to 40 returned UNKNOWN.

The proof inputs are normalized policies, any witness or partition, the input binding and the selected model. The raw parser, toolchain and host remain trusted. A receipt records one tree and run. Documentation edits change the tree digest. Keep the release receipt separate from the working tree receipt.

## Next backlog

These are follow-ups for the repository. None changes the published package or assigns a new version.

| Priority | Status | Evidence still needed |
| --- | --- | --- |
| P1 | MISSING | Compare per-packet latency and memory for linear, prepared and indexed lookup on pinned inputs. Include hits, misses, early deny and late permit. Report construction separately, sample counts, environment, distribution and memory method. |
| P1 | PARTIAL | Distinguish diagnostic and checked results at the interface. A diagnostic PASS or exhausted proof budget must yield no transaction. |
| P1 | PARTIAL | Offer a generation-bound Go path and verify single consumption, stale state, readback and rollback under one writer. Keep the reusable API documented. |
| P1 | PARTIAL | Investigate counter-only drift under live traffic while retaining changes to handles, structure, predicates, verdicts and generation as blocking differences. |
| P2 | PARTIAL | The bulk diff is diagnostic. Cross-check each selected bulk witness against both reference decisions and original indices. Track peak live regions separately from charged work and certificate leaf limits. |
| P2 | MISSING | Certify a proposed batch of rule removals against the final list with index remapping before recommending any deletion. |

See the [integration acceptance cases](roadmap-v0.0.2.md#separate-repository-work). All deployment policy, identity, exclusive writing and recovery remain with the consumer.
