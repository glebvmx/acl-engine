# Rattle ACL Engine v0.0.4

[Quick start](../README.md#try-the-example) · [Go API and CLI](go.md) · [Verification](verification.md#verify-locally) · [Previous version](release-v0.0.3.md)

This source distribution adds checks for the size of an ACL change, the reproducibility of a saved report and the path of a translated connection. The CLI reads policy files and produces evidence. No command installs firewall rules.

The standalone [`rattle_net_acl` core](library.md#install-version-002) stays at **0.0.2**. Existing core users can keep their Bazel target, archive and SHA-256 pin. The [eight-file archive](../dist/rattle_net_acl-0.0.2.tar.gz) has SHA-256 `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`.

## Changes since v0.0.3

- [`acl measure` and `Engine.Measure`](go.md#checked-volumes) check eight IPv4 totals with AnTT. A packet that violates two constraints contributes once to `impact.violating`. A successful measurement can report violations. Use `verify` for the policy decision.
- [`acl recheck` and `control.Recheck`](go.md#recheck-a-report) reproduce a decision or measurement from the original input bytes and compare the complete report. A reproduced FAIL still exits 1. An inconclusive check or a mismatch exits 2. MATCH never grants permission to submit a transaction.
- [`acl forwarding`](forwarding.md) checks up to 32 declared IPv4 translation choices in both directions at FORWARD. Supply the route generation and the hashes of both the route and binding files. The [translation model](translation.md#interfaces-for-each-allocation) supports distinct DNAT outputs and asymmetric return paths. [`acl execution`](execution.md#compile-a-dual-stack-acl) can compile a dual-stack ACL or inspect an explicit chain program. These checks operate offline.
- [`ReadbackFence`](backend.md#uncertain-transaction-outcomes) lets an external writer identify the previous or candidate policy after an uncertain submission. `CheckRecovery` also checks the rollback batch against the saved listing. Neither result authorizes a retry or rollback.

## Upgrade from v0.0.3

1. Upgrade the [Go command](go.md#commands) and the trusted proof checkout together. Use a clean checkout at the chosen revision. Both `acl version` and `acl --version` should print the following fields.

   ```json
   {"core":"rattle_net_acl","core_version":"0.0.2","kind":"version","name":"Rattle ACL Engine","version":"0.0.4"}
   ```

2. Update consumers that enumerate `components.model_sha256`. It now includes `control/measure.go`. Capture fresh inputs and obtain new [live approvals](backend.md#from-evidence-to-a-single-transaction) before submitting changes. The live profile remains limited to one IPv4 input table.
3. Keep the original input files and reports. [Coverage.antt](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Coverage.antt) changed, so `acl replay` rejects a v0.0.3 `profile` FAIL with `stale model digest` even when the inputs are unchanged. `acl recheck` compares the entire report and rejects a different `coverage_sha256`. Generate fresh reports from the original input bytes for v0.0.4. To reproduce a historical result, use the engine and proof checkout from the original revision.
4. For `ipv4-volumes/v1`, read the five `counts` and three `impact` values as decimal strings. `input_sha256` holds the submitted file digests. `input_model_sha256` identifies `Input.antt`. Regenerate development reports that lack `impact` or use a single string for `input_sha256`. Recheck requires the complete report, limited to 4 MiB.

## Reproduce the checks

Use a Git clone with both original core revisions available. The [portable CI job](../.github/workflows/ci.yml) checks formatting, Go vet, short tests and both core archives. For the full run, follow the [Linux toolchain and guest requirements](verification.md#verify-locally) and run `./scripts/verify.sh --netns`. Provide QEMU on PATH or set `ACL_QEMU` to a trusted absolute executable path. The guest image accepts static or dynamic BusyBox.

The [recovery tests](backend.md#recovery-tests) interrupt the writer and a disposable virtual machine before submission, before readback and before confirmation. They check both the protected service and the service removed by the candidate. These results cover the tested Linux environments. Physical power loss, authenticated management access and deployment-specific behavior still require [independent qualification](gateway.md#remaining-platform-tests). See the [evidence matrix](roadmap-evidence.md) for the limits of each proof and test.
