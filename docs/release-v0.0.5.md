# Rattle ACL Engine v0.0.5

[Quick start](../README.md#try-the-example) · [Go API and CLI](go.md) · [Verification review](review-v0.0.5.md) · [Previous version](release-v0.0.4.md)

This source release lets you check every rule for shadowing, reproduce more analyses and identify the proof models behind IPv4 decisions. The CLI reads policy files and reports evidence. It never installs firewall rules.

The standalone [`rattle_net_acl` library](library.md#install-version-002) stays at **0.0.2**. Its archive, Bazel target and SHA-256 pin are unchanged.

## Check an entire ACL

With the [CLI and proof checkout](go.md#commands) ready, run these commands from the repository root.

```sh
.work/acl shadows examples/shadow.json >.work/shadows.json
.work/acl recheck shadows examples/shadow.json .work/shadows.json
```

The [example](go.md#check-every-rule) yields NONE, PARTIAL, FULL and NONE in original rule order. A successful recheck returns MATCH. To assess several deletions together, use [`remove`](go.md#batch-removal) on the original ACL with all proposed indices.

The scan and all per-rule proofs share a work budget and a 90-second deadline. In a test of the [128-rule EDGE-IN input](scaling.md#reproduce-the-example), `CheckShadows` reached that deadline with the default budget. An incomplete analysis returns UNKNOWN without a partial list. Use `shadow` for one index when a full scan is too costly. A successful policy check with `verify` does not guarantee that `shadows` will finish.

## Upgrade from v0.0.4

1. Update the Go command and the trusted proof checkout together. Confirm that `acl version` reports engine `0.0.5` and core `0.0.2`.
2. Update [verification report readers](go.md#verification-reports). CLI `verify` now emits `rattle-acl-engine/v2` for PASS and FAIL. Both include hashes of Coverage, Input and PacketSets alongside the input and proof hashes. In Go, use `Approval.ReceiptV2()` for PASS and `Rejection.Report` for a checked rejection with code 1. `Approval.Receipt()` still serves v1 PASS readers.
3. Keep the original inputs, reports and revision for historical checks. Current `recheck verify` requires v2. Run `verify` again on the original three files to obtain the missing model hashes. Changing the schema label alone cannot supply them. Regenerate reports for current use when proof terms or models change, including profile, measurement, execution, routing and forwarding reports.
4. Refresh [live approvals](backend.md#from-evidence-to-a-single-transaction) before submitting a change. Both live approval formats now include `proofs/Lib.antt`, `proofs/Indexed.antt` and `proofs/Invariants.antt` in `components.model_sha256`. Update readers that enumerate those files. The compiler must be a readable, nonempty regular file. Live approval versions are independent of the CLI report schema.

## What a recheck establishes

[`acl recheck`](go.md#recheck-a-report) now also accepts `equivalent`, `shadow`, `shadows` and `remove`. Supply the original operands, including any indices, followed by the saved report. A reproduced FAIL or DIFFERENT exits 1. A mismatch or incomplete check exits 2. Rechecking never grants permission to write.

For `equivalent` and `remove`, a match confirms the result under the current proof checkout. These reports identify the inputs and proof terms but omit the individual model hashes. Keep the trusted source revision with each report.

## Verification and limits

The [15 checks](roadmap-v0.0.5.md) cover route selection and counterexamples, volume conservation, input binding, rule events, network models and interrupted recovery. The [recovery tests](backend.md#recovery-tests) exercise storage errors and interruption during rollback. A writer must reconcile unfinished journal files and kernel state before retrying. The live backend still covers one IPv4 input profile. A deployment requires [separate checks](gateway.md#remaining-platform-tests).

Use a full Git clone for the [reproduction procedure](review-v0.0.5.md#reproduce-acceptance). [Portable CI](../.github/workflows/ci.yml) runs short Go tests and archive checks. The Linux suite also checks proofs, negative controls, traffic in isolated network namespaces and recovery after virtual power loss. A full verification receipt requires both Go package summaries and all [203 named results](../scripts/required-tests.txt).
