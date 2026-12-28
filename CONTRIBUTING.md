# Contributing to Rattle ACL Engine

[Project](README.md) · [Roadmap](ROADMAP.md) · [Verification guide](docs/verification.md)

Small, reproducible policy examples are especially useful. Use documentation addresses and synthetic ACLs. Keep live firewall configurations, credentials and internal hostnames out of public issues and pull requests.

For a suspected security problem, follow [Security reports](SECURITY.md) before sharing a reproducer.

## Report a disagreement

Include the current ACL, candidate and operator file separately. Give the exact command, expected result, actual exit code and the smallest packet that demonstrates the problem. State whether it happened in the Go adapter, the policy model, the AnTT check or a network test.

Build the [Go command](docs/go.md#commands) once. This negative control should exit 1 and identify unauthorized TCP access to port 443.

```sh
.work/acl diff examples/current.json examples/candidate.json examples/operator.json
```

## Check a change

[GitHub Actions](.github/workflows/ci.yml) checks pushes and pull requests to `main`. With the complete Git history available, reproduce the Go checks from `control/` using `go vet ./...` and `ACL_REQUIRE_HISTORY=1 go test -short -count=1 ./...`. The short suite covers Go diagnostics, CLI behavior, models and both release archives. It skips checks that require Rattle, AnTT or isolated Linux networking. Only the full network suite produces a full verification receipt.

Run the following checks from the repository root for changes to the proof or integration paths.

1. Use the [pinned toolchain](docs/verification.md#verify-locally). Run `./scripts/verify.sh` from the repository root.
2. For analyzer or Linux behavior, run `./scripts/verify.sh --netns` on a Linux test machine that supports unprivileged user and network namespaces. The network fixture belongs in a fresh namespace.
3. Add a positive example and a negative control for changes in semantics. A malformed input or an exhausted budget must never produce a checked PASS.
4. Describe the checked claim, remaining trusted inputs and any untested scenarios in the pull request. Keep generated Bazel output and `.work/` out of Git.

For changes to first-match behavior, check the winning rule index as well as the verdict. For proof changes, show that a falsified claim is rejected for the intended reason.

## Document the evidence

Record the tested revision, exact command, exit code and input fixture. Separate machine-checked statements, executable tests and environment assumptions. For a change to a proof boundary, include the relevant hypothesis and the example that fails without it. Link the corresponding [audit item](docs/review-v0.0.2.md) and update the guide if observable behavior changes.

Exercise public API changes from the [independent consumer](wire/src/main.rt). Keep the Go engine outside the Bazel library target. Preserve existing tagged archives and pins. Document the engine version, core version and source revision separately. Changes to the engine do not require repackaging an unchanged core.
