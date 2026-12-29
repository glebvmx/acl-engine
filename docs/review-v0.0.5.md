# Engine 0.0.5 verification review

[Checklist](roadmap-v0.0.5.md) · [Milestone evidence](roadmap-evidence.md) · [Last release](release-v0.0.4.md)

This review starts from [the 0.0.4 sources](https://github.com/glebvmx/rattle-acl-engine/tree/7b44ed4e426673eee91f9ae810f9dd48d16c065c). Three gaps affected the reliability of evidence. A route rejection could select an interface outside the chosen path. A journal could fit the input limit and exceed the read limit after encoding. A complete-looking test log could lose individual cases. The checks below exercise those failures and the changes to the engine. The core package API and both original archives stay unchanged.

## Results by criterion

| ID | Reproduction and expected observation |
| --- | --- |
| A1 | [TestRouteWitness](../control/paths_test.go) replaces the selected `tun0` with `tun1` in both terms. [Routing](../checks/proofs/Routing.antt) rejects the off-path output. The multipath tests retain valid violations and all-safe decisions. |
| A2 | [Required results](../scripts/required-tests.txt) retain all 145 names from the 0.0.4 full log, including 16 drift and readback results missing from its script gate. This cycle adds 58 names. The [gate](../scripts/check-results.sh) checks both package summaries, 85 top-level tests and 118 named subtests, including each readback fence and all twelve input drift cases. Its self-test drops each result in turn, truncates individual PASS lines and package output, and injects failures and skips. |
| A3 | [TestRecoveryJournal and TestRecoveryConsumer](../control/consumer_test.go) exercise the exact encoded limit, one byte over and an 819,200-byte listing. The oversized checkpoint fails before submission. |
| B1 | [TestReceiptCompatibility](../control/verify_test.go) retains the original Go receipt. [CLI rechecks](../control/cmd/acl/recheck_test.go) reject changed model identities for PASS and FAIL. Use the [migration instructions](go.md#verification-reports) for older reports. |
| B2 | [TestAnalysisRecheck](../control/cmd/acl/recheck_test.go) reproduces equivalence, shadow, all-rule and removal reports. Changes to an index, witness, mapping or source during verification invalidate the comparison. No replay creates an approval. |
| B3 | The [consumer](backend.md#recovery-tests) stops on write, file sync, rename or directory sync failure. The supervisor checks both live services and the unchanged rules and handles after each fault. A second interruption after rollback submission requires new observation of the saved state, actual table, generation, counters and both TCP services. |
| C1 | [Direct enumeration](../control/enumeration_test.go) checks eight counts on 528 headers in each of 24 seeded trials. [TestMeasuredChanges](../control/measure_test.go) alters each sum separately and requires proof rejection. |
| C2 | [TestShadowList](../control/recheck_test.go) and the CLI exercise empty, clear, partial and full cases. Each original index needs a proof. A sparse diagnostic mismatch or exhausted shared budget leaves no checked list. |
| C3 | [TestProfileDigests](../control/models_test.go) changes whitespace in each input. Fresh verdicts survive the change. Mixing proof terms from two byte sequences fails for both verdicts. |
| D1 | [Hook visibility](execution.md) covers local, outbound and IPv6 terms. The [Linux comparisons](../control/topology_test.go) exercise two UDP ports across three hooks and both families, including a later drop after an early accept. |
| D2 | [TestTrackingRefutations](../control/network_limits_test.go) checks six separate counterexamples. Changing only the recorded view invalidates each replay. [Tracking](tracking.md) distinguishes four kernel observations from two model-only views. |
| D3 | [Mapping tests](../control/network_limits_test.go) check collisions in both orders, accept 128 translation or 32 forwarding choices at generation and refuse 129 or 33. A test worker stalls after receiving the two exact proof terms. Timeout returns UNKNOWN with no saved result. The fixture simulates a stalled build. Successful proofs use the real compiler on separate examples. [Both split paths](forwarding.md) exercise asymmetric replies. |
| E1 | [TestRouteOrigin and TestRouteSelection](../control/paths_test.go) preserve the original row across sorting as Go re-parses the captured bytes, including two metrics for one output. A false source position fails. Equal ranks, tunnel loss, fallback and generation changes have separate checks. |
| E2 | [Live component tests](../control/backend_test.go) change each core proof or compiler between check and use. Both approvals fail closed. [Backend events](../checks/proofs/Backend.antt) preserve the winning index, including explicit deny versus no match. Kernel counter checks are separate. |
| E3 | Use the procedure below on one tree. Keep the independent review and [push CI run](https://github.com/glebvmx/rattle-acl-engine/actions/workflows/ci.yml) tied to the same published commit. |

## Recorded run

[Implementation commit d9fdb12](https://github.com/glebvmx/rattle-acl-engine/commit/d9fdb12f17e0a220ed339834a748e9b623f8ab8c) passed [push CI](https://github.com/glebvmx/rattle-acl-engine/actions/runs/52509137362) and an independent source review. The offline command passed 75 top-level tests. Both `--go` and `--netns` passed the 203 required results and the two package summaries, without failures or skips. Each run recovered all three interrupted guests. The interpreter block recorded only its initial control probe.

The input manifest matched all 177 Git files. Seven proof artifacts matched the proof manifest. Removing each individual result or either package summary from a copy of the full log invalidated it. These SHA-256 digests identify the recorded run of the implementation commit. Recheck later revisions with their own receipts.

| Evidence | SHA-256 |
| --- | --- |
| Input manifest | `b549ca10c7805a1dada3f53d90bbe65f8403cdfbaa0651b6e2bec4cf96472639` |
| Proof manifest | `7139d9525dc08be2754faf6396df11101583f41d517798caef6a1503e4c47e09` |
| Network run Go log | `0dcad5312f353b4eda2f76efa691687ce416e1f7cca738edf11dc39e4902149a` |
| Full manifest | `2e8ee3fbfc1c0744538259272d8d1069828ff88a7c98f71b81c0720b96247371` |

## Reproduce acceptance

Use the [pinned tools](verification.md#verify-locally) and the [isolated recovery prerequisites](backend.md#recovery-tests). Run serially in a disposable environment with Python unavailable and full Git history.

```bash
set -euo pipefail
export ACL_REQUIRE_HISTORY=1 LC_ALL=C
ACL_QEMU=$(command -v qemu-system-x86_64)
export ACL_QEMU
test -x "$ACL_QEMU"
bash scripts/check-results.sh --self-test
scripts/verify.sh
scripts/verify.sh --go >.work/go-check.log 2>&1
bash scripts/check-results.sh .work/go-check.log
scripts/verify.sh --netns
bash scripts/check-results.sh .work/control-go.log
sha256sum -c .work/full-e2e.sha256 .work/e2e.sha256 .work/proofs.sha256
```

For a trusted release check, set `revision` to the full reviewed commit and `receipt` to the full manifest digest recorded independently at test time. Run the following in Bash after the tests and publication.

```bash
set -euo pipefail
export LC_ALL=C
test "$(git rev-parse HEAD)" = "$revision"
test "$(git ls-remote --exit-code origin refs/heads/main | cut -f1)" = "$revision"
printf '%s  .work/full-e2e.sha256\n' "$receipt" | sha256sum -c -
sha256sum -c .work/full-e2e.sha256 .work/e2e.sha256 .work/proofs.sha256
git ls-tree -r --name-only "$revision" | sort | while IFS= read -r path; do
    hash=$(git cat-file blob "$revision:$path" | sha256sum)
    printf '%s  ./%s\n' "${hash%% *}" "$path"
done | cmp - .work/e2e.sha256
```

Require successful exits, the shared Rattle and Go fixtures, negative proof controls, guest restarts and the full network log. The first two runs cannot issue a fresh full-suite receipt. Portable CI checks formatting, short tests, script checks and the original archives. Its success alone cannot establish a kernel observation or a proof result.

## Assurance boundary

[Measure](../checks/proofs/Measure.antt) proves volume conservation for each valid cut and by induction for the sum over all leaves of any checked tree. The checker evaluates the eight policy-specific sums for the supplied tree. The small-domain experiment independently compares them with packet enumeration. A general cardinality theorem for each policy predicate remains outside this result.

The [nine bounded milestones](roadmap-evidence.md) keep their limits. Go still parses and hashes inputs and projects route eligibility. The model accepts the supplied connection classification, finite allocations and generation. Maximum-size parsing does not guarantee a completed proof within budget. The backend covers a restricted input profile. The kernel, live state collection, physical storage and end-to-end management path remain operational dependencies for a deployment.
