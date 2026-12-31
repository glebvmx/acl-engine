# Core 0.0.4 mixed header counts

[Roadmap](core-roadmap-v0.0.4.md) · [Install](library.md#install-version-004) · [Compiler and prerequisites](verification.md#verify-locally)

## Certificate

For one fixed context, [Mixed](../specs/Mixed.antt) checks the five ordered lists together. Each slot contains a predicate and an enable bit. Use `Bound` to prove that the slot projections match externally supplied rules and bits. [ProfileMeasure](../checks/proofs/ProfileMeasure.antt) derives the bits from Engine interface guards and proves agreement with the profile for valid policies and headers. Core alone assumes that the caller chose the intended context, operands and bits.

Supply a tree triple for IPv4, a triple for IPv6 and the two proposed totals in that order. Each `totals` record lists added access, removed access, unauthorized access, missing management, isolation violations, same-action winner changes, the union of violations, and the intersection of unauthorized access with isolation. The last field counts headers already in the union. An exception can remove the unauthorized flag while isolation still contributes to the union.

`Certificate` requires both checks and both equalities. Applying `certify` yields equality to the two direct finite sums. A rejected tree or invalid list provides no certified total. Calling `compute` alone bypasses those obligations. A valid nonzero violation count is a successful measurement.

## Reproduce the checks

Run from the repository root in a full checkout with the pinned compiler and the prerequisites for the [guest tests](verification.md#verify-locally).

```sh
export ACL_REQUIRE_HISTORY=1
scripts/verify.sh --local
(cd control && go test -count=1 -run '^TestReleaseArchives$' -v .)
scripts/verify.sh
scripts/verify.sh --go
scripts/verify.sh --netns
sha256sum --check --quiet .work/{full-e2e,e2e,proofs}.sha256
```

Local and archive clients import the same public target. The offline run checks the general theorems, [claims](../measure-client/proofs/Claims.antt), [false claims](../measure-client/reject.antt) and [executable](../measure-client/src/main.rt). The following results distinguish proofs over arbitrary inputs from evaluations of specific fixtures.

| Item | Evidence | Result |
| --- | --- | --- |
| A1 | `locate`, `unique`, `admissible` | Valid normalized headers belong to one of six roots and membership implies validity. |
| A2 | `Bound`, `ordered`, executable and short/long masks | Disabled row 0 leaves winner 1. Both wrong lengths and a disabled /129 suffix fail. |
| A3 | `agreement`, `all_enabled`, `ipv4`, explicit and implicit examples | All-enabled decisions and audits agree. Index zero differs from no winner. |
| A4 | `disjoint_changes`, `disjoint_missing`, `isolation`, `winner` | Only unauthorized access and isolation can overlap among violations. A moved IPv6 TCP winner changes 2^288 indices without changing access. |
| B1 | `split_nonempty`, [Measure](../specs/Measure.antt) cut lemmas | Closed children cover the parent once. A pivot at 2^128 and a split on the singleton control port fail. |
| B2 | `uniform_leaf`, hidden winner and universe | An earlier /128 forces a split even for identical actions. A uniform violation passes. |
| B3 | `check`, `Certificate` | Missing control tree, omitted split and invalid opposite-family suffix fail. |
| B4 | `count_exact`, `exact` | For any audit predicate the accepted sum equals the direct indicator sum over the bounded grid. |
| C1 | `certify`, wrong unit and swapped totals | Both families are bound to the same policy. All three false equalities fail. |
| C2 | `equal_iff`, `clean_iff`, `same`, `safe` | For checked coverage, zero gains and losses characterize access equality. Zero union characterizes clean audits. |
| C3 | `universe`, `maximum`, `ping`, `empty` | Permit-all adds 2^97 + 2^64 and 2^289 + 2^256 headers respectively, all unauthorized and violating. Both maximum TCP and ICMPv6 singleton cases add one each. Empty valid lists give zero. |
| C4 | [TestCoreWindows](../control/mixed_measure_test.go) via offline verification | 72 direct Rattle decisions match Go. Nine checked partitions match all eight counts. Each /0 window gains four headers and each narrower window gains two. |
| D1 | [Checkout consumer](../scripts/check_library.sh) | Exit 70, identical executable and verdict, empty verdict axiom file. Ten false claims give eleven errors including two for the swap. |
| D2 | [TestReleaseArchives](../control/archive_test.go) and modified copy | All 13 files match the source commit. A changed archive fails before compilation. |
| D3 | Fresh archive consumer and Engine integration | Require the same verdict and rejections, both full runs, review and CI on one integration revision. Check release downloads separately after publication. |

## Version and evidence

[Source 0487534](https://github.com/glebvmx/rattle-acl-engine/commit/0487534e1c60e1ad36fbc0f8a9288d3ac9ab7003) changes `MODULE.bazel`, `src/lib.rt`, `proofs/Invariants.antt` and `specs/{Lib,Measure,Mixed}.antt` in the package. The [archive at 65bc357](https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/65bc357cc43ad21d49d0a47014bc290b96112575/dist/rattle_net_acl-0.0.4.tar.gz) has SHA-256 `4d4875b800f8d975b270fb20889f3802eb85678efed7080eeed56b20c7bd16a7`. Reuse those bytes. Preserve the older Engine tag `v0.0.4` and use `core-v0.0.4` for a future Core release.

The Engine 0.0.19 integration tracks the moved Measure model and binds both new Core modules in live approvals. [Regenerate reports and approvals](go.md) from the matching checkout. The initial integration required 459 named results. The [Engine manifest](../scripts/required-tests.txt) adds the profile measurements and retains five guest power cuts in each full run. The final receipt binds source files, proof outputs and the Go log. CI checks the portable subset. See the [Engine command and report format](profile-measure.md) for the interface-aware client. The proofs cover normalized headers. They assume the decoder and snapshots and make no claim about traffic frequency, reachability or live IPv6 installation.
