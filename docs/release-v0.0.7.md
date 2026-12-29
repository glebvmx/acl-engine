# Rattle ACL Engine v0.0.7

[Quick start](../README.md#try-the-example) · [Go API and CLI](go.md) · [Verification review](review-v0.0.7.md) · [Previous release](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.6)

This source release speeds up shadow checks for nested IPv4 rules and makes it easier to tell which specification and live snapshot a decision used. The standalone [`rattle_net_acl` library](library.md#install-version-002) stays at **0.0.2** with the same archive and SHA-256.

## Check a whole ACL

An earlier deny for every IPv4 source can hide many later permits. In the [128-rule regression](review-v0.0.7.md#mixed-shadow-lists), a TCP deny for `0.0.0.0/0` precedes 127 host permits for the same destination and port. The scan previously hit the 90-second deadline. One AnTT certificate now covers the list. The first rule gets `NONE`, the other 127 get `FULL`, and rechecking returns `MATCH`.

To try a smaller [example](../examples/shadow.json), set up the [CLI](go.md#commands) and [proof toolchain](verification.md#verify-locally), then run these commands from the repository root.

```sh
.work/acl shadows examples/shadow.json >.work/shadows.json
.work/acl recheck shadows examples/shadow.json .work/shadows.json
```

The four labels are `NONE`, `PARTIAL`, `FULL` and `NONE` in rule order. The third rule (index 2) is unreachable because the second rule (index 1) already matches every packet it could match. To check several proposed deletions together, use [`remove`](go.md#batch-removal) with all the original indices.

## Upgrade from v0.0.6

1. Update the Go command and trusted proof checkout together. Check that `acl version` reports engine `0.0.7` and core `0.0.2`. Use the [pinned Rattle control A compiler](verification.md#verify-locally). The source release excludes the compiler. Keep the previous toolchain and checkout for historical reports.
2. Regenerate [reports](go.md#verification-reports) from the original input bytes. All `recheck` modes and profile `replay` now require `spec_sha256` for the shared core specification, even when the schema name is unchanged. A `shadows` report carries the digest on the list and on every row. An empty list still requires it.
3. Refresh live approvals. Update strict readers of [backend rejections](backend.md#policy-rejections) to accept `rattle-nft-rejection/v1`, including `snapshot`, `comparison`, `components` and `proof_sha256`. Both comparison modes record the generation. Only counter comparison includes the namespace. A checked rejection carries no transaction.

## Verification and limits

The [15 checks](roadmap-v0.0.7.md) cover grouped proofs, report identity, recovery and isolated network behavior. [Portable CI](../.github/workflows/ci.yml) checks Go, the CLI and both core archives. The [full suite](verification.md#verify-locally) also checks proofs, namespace traffic and recovery after virtual power loss. Each full Go and namespace run must pass all [257 required results](../scripts/required-tests.txt) and both package summaries.

The default scan budget remains one million work units and 90 seconds. Difficult overlaps can still exhaust either limit. An incomplete scan returns `UNKNOWN` (exit 2) without a partial list. The [nine bounded milestones](review-v0.0.7.md#scope-through-v100) retain their limits. The live backend covers one IPv4 input profile. The CLI never installs firewall rules.
