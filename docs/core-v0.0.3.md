# Core 0.0.3 and Engine 0.0.18

[Roadmap](core-roadmap-v0.0.3.md) · [Installation and migration](library.md#install-version-003) · [Toolchain and prerequisites](verification.md#verify-locally)

## Candidate identity

The [source revision](https://github.com/glebvmx/rattle-acl-engine/commit/990e8e9cf67e83b5d96d250f111719881d3e3899) changes `MODULE.bazel`, `src/lib.rt`, the specifications and the invariant and indexing proofs. It moves the coverage, packet-set and shadow modules into the public target. The source archive also carries the build definition, proof root and license. The Engine updates proof generation, model paths, digests and version reporting. The [archive test](../control/archive_test.go) compares the Git revision, exact member set and all eleven files. Set `ACL_REQUIRE_HISTORY=1` in a full checkout.

[Archive pinned in Git](https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/0ba36a73cd7c0f0c22d4180f1f53492029534204/dist/rattle_net_acl-0.0.3.tar.gz) · [Checksum](../dist/rattle_net_acl-0.0.3.tar.gz.sha256)

```text
c57d8b3afa9e30557e49ab9dfbb4a1b63fe3c9818393379f17535da0a685b341  rattle_net_acl-0.0.3.tar.gz
```

Use those bytes for all subsequent checks and distribution. The intended release tag is `core-v0.0.3`. The existing `v0.0.3` denotes Engine. Engine 0.0.17 and the two historical library packages retain their original pins.

## What each check establishes

Run `scripts/verify.sh --local` for the checkout clients. Run `scripts/verify.sh` for the following offline checks. The generated programs run on the pinned x86-64 toolchain.

| Item | Input and expected result |
| --- | --- |
| A1–A2 | [Mixed classifier](../src/lib.rt) contracts against the [bounded model](../specs/Lib.antt). An invalid opposite-family suffix invalidates the whole policy. A fragment never enters the scan. |
| A3 | `v4_agreement` relates every IPv4 embedding to checked classification. The [offline bridge](../checks/proofs/Network.antt) checks both validators and the match relation for arbitrary headers and predicates. |
| A4 | [Prefix cases](../control/fixtures_test.go) compare the Core predicate with Go netip at both endpoints and adjacent representable addresses for all 129 widths. [Client goals](../core-client/proofs/Claims.antt) and executable cases cover widths, port limits, host bits, control protocols and malformed inputs. |
| B1, D1 | [TestMixedCore](../control/core_test.go) emits Rattle checks from Engine decisions on the same packets and ordered lists. They compare validity, action, original winner, change type and each violation flag. Exceptions leave isolation active. The EDGE-IN client replays the first added IPv4 witness with the full candidate. |
| B2 | [PacketSets](../specs/PacketSets.antt) checks all three protocol trees and bounded operands. A broad permit and two adjacent permits have equal access. A different-access witness binds both complete decisions. An omitted split or false winner fails. |
| B3 | [Shadow](../specs/Shadow.antt) binds the complete list and position. One earlier rule, two overlapping denies, a last-port gap, an empty prefix and a false target exercise the labels. |
| B4 | `first_prefix` proves equality at any starting index. `keep_prefix` requires valid lists and coverage for the chosen protocol. `keep_five` needs independent evidence for all five operands. [Differential replay](../control/diff_prefix_test.go) checks incomplete coverage. The [volume fixtures](../control/volume_union_test.go) retain the 537 and 643 unit budgets. |
| C1–C2 | [Invariants](../proofs/Invariants.antt) bind validation to a borrowed policy. [Index proof](../proofs/Indexed.antt) preserves the full decision. The client exercises bucket hits, misses and unusable hints. Borrowed mutation must fail compilation. |
| C3 | The generated scale cases check offsets, all three decisions and target sizes. See the table below. |
| D2 | [Proof generator](../control/checker.go) imports packaged checks and rechecks the model digests. [Bindings](../control/terms.go) tie submitted order, bounded operands and complete witness decisions to the checked representation. Shadow bindings retain the suffix and position. [Live input tests](../control/live_inputs_test.go) change only the Shadow module and require both approval modes and saved rejections to fail preflight. Failed verification or exhausted search remains UNKNOWN. |
| D3–D4 | [Consumer harness](../scripts/check_library.sh) tests the legacy client with both earlier pins and the [new client](../core-client/src/main.rt) with the local and archive modules. It corrupts a copy before compilation. A fresh output base and module use the archive override with downloads off. Both verdicts must match byte for byte, have no axioms and exit with 70. Both runs reject all four [false claims](../core-client/reject.antt) and borrowed mutation. |

## Mixed lookup costs

The first N−1 rules are overlapping IPv4 TCP denies. A UDP permit for the largest IPv6 address comes last. The index targets that exact /128. Each triple gives linear, prepared and indexed rule inspections. Setup counts validation and bucket construction. Queries include linear revalidation. The archive check binds the measured checkout to the exact reviewed loop bodies. The counts follow from the loop bounds, checked offset and exact winners. They measure work in rules, independent of wall-clock speed.

| Rules | Shared bytes | Setup | Late permit | Early overlapping deny | Miss outside bucket |
| ---: | ---: | --- | --- | --- | --- |
| 128 | 6,144 | 0 / 128 / 256 | 256 / 128 / 1 | 129 / 1 / 1 | 256 / 128 / 128 |
| 256 | 12,288 | 0 / 256 / 512 | 512 / 256 / 1 | 257 / 1 / 1 | 512 / 256 / 256 |
| 512 | 24,576 | 0 / 512 / 1024 | 1024 / 512 / 1 | 513 / 1 / 1 | 1024 / 512 / 512 |
| 1024 | 49,152 | 0 / 1024 / 2048 | 2048 / 1024 / 1 | 1025 / 1 / 1 | 2048 / 1024 / 1024 |

The borrowed slice, prepared view and indexed view retain 16, 24 and 64 bytes respectively, excluding shared storage of 48 bytes per predicate. The generated program checks these layouts with `size_of_val`. Keeping both views costs 88 bytes. A miss or an overlapping first rule can leave the entire list to scan. One bucket requires up to N extra setup inspections and provides no worst-case asymptotic improvement.

## Qualification boundary

After offline verification, run `scripts/verify.sh --go` and `scripts/verify.sh --netns` with the [required guest and network setup](verification.md#verify-locally). The [manifest](../scripts/required-tests.txt) includes 456 names across 163 top-level tests. Verify the exact checkout against `.work/full-e2e.sha256`, `.work/e2e.sha256` and `.work/proofs.sha256`. The [portable CI](../.github/workflows/ci.yml) checks scripts, history, archive pins and short Go tests. Check independent review and CI against the same integration SHA.

The checker trusts decoding, projection into terms, the pinned toolchain and stable caller snapshots. Prefix search and the differential examples are diagnostic. Whole-policy certificates in this package cover IPv4. The mixed packet model excludes interfaces, zones and connection state. A packet audit cannot authorize installation. The live IPv4 boundary is unchanged.
