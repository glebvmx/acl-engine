# Rattle ACL Engine v0.0.3

[Quick start](../README.md#try-the-example) · [Go API](go.md#one-snapshot-for-two-checks) · [Verification](verification.md#verify-locally) · [Core installation](library.md#install-version-002)

This source release introduces the engine as the main entry point for checking ACL changes. Use the full repository checkout for the Go verifier, CLI, AnTT checks and Linux fixtures. The engine reads policy files and reports decisions. Its commands never install firewall rules.

## Changes since v0.0.2

- Capture the current ACL, candidate and protected operator policy once with [`control.NewEngine`](../control/engine.go). Run diagnostics and check a proof against the same bytes. Existing `Compare`, `Verify` and `VerifyWithBudget` callers remain supported.
- Run `acl help` to explore commands and `acl version` to identify both components. Use `diff` for analysis and `verify` for a checked decision. Block on FAIL, UNKNOWN, missing output or a process error.
- The verifier, CLI, network models and test programs now use Go. Rattle and AnTT remain responsible for the executable core and proofs. Checked operations require the [pinned toolchain](verification.md#verify-locally).
- [Live counter comparison](backend.md#optional-counter-comparison), [batch removal](go.md#batch-removal), [witness replay](profile.md) and [partition measurements](scaling.md#peak-partition-storage) are available. Checked recommendations retain the verified bytes. Live checks bind the compiler identity to the resolved toolchain root.
- [Gateway guidance](gateway.md) describes the limited IPv4 input profile, external writer requirements and recovery responsibilities. Offline network models cannot issue live approvals.

## Upgrade

Run `git checkout --detach v0.0.3` in a clean clone with the release tag, then follow the [build instructions](go.md#commands). Preserve the original source history for archive comparisons. For the full test suite, use Linux with disposable namespaces and run `scripts/verify.sh --netns` from the checkout root.

Upgrade the CLI and the trusted proof checkout together. The live backend now includes `control/engine.go` in `components.model_sha256`. A checkout missing this file yields UNKNOWN. Update report readers that enumerate model files and obtain fresh approvals after upgrading.

The Rattle module and public Bazel target retain the name `rattle_net_acl`. The [eight-file core archive](../dist/rattle_net_acl-0.0.2.tar.gz) is still **0.0.2**, with SHA-256 `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`. Existing core installations need no changes. The GitHub source download includes the entire repository and has a different digest.

The [earlier review](review-v0.0.3.md) and [follow-up review](review-v0.0.4.md) document repository checklists on prior commits. Their numbers identify review cycles. The [engine tests](../control/engine_test.go) cover snapshot isolation, checked counterexamples, stale input rejection and cancellation.
