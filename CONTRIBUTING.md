# Contributing

[Project](README.md) · [Roadmap](ROADMAP.md) · [Verification guide](docs/verification.md)

Small, reproducible policy examples are especially useful. Use documentation addresses and synthetic ACLs. Keep live firewall configurations, credentials and internal hostnames out of public issues and pull requests.

For a suspected security problem, follow [Security reports](SECURITY.md) before sharing a reproducer.

## Report a disagreement

Include the current ACL, candidate and operator file separately. Give the exact command, expected result, actual exit code and the smallest packet that demonstrates the problem. State whether it happened in the Go adapter, the Python reference, the AnTT check or a network test.

An intentional rejection is a useful control. For example, the following command should exit 1 and identify unauthorized TCP access to port 443.

```sh
python3 -IB scripts/acl_diff.py examples/current.json examples/candidate.json --operator examples/operator.json
```

## Check a change

1. Use the [pinned toolchain](docs/verification.md#verify-locally). Run `./scripts/verify.sh` from the repository root.
2. For analyzer or Linux behavior, run `./scripts/verify.sh --netns` on a Linux test machine that supports unprivileged user and network namespaces. The network fixture belongs in a fresh namespace.
3. Add a positive example and a negative control for changes in semantics. A malformed input or an exhausted budget must never produce a checked PASS.
4. Describe the checked claim, remaining trusted inputs and any untested scenarios in the pull request. Keep generated Bazel output and `.work/` out of Git.

For changes to first-match behavior, check the winning rule index as well as the verdict. For proof changes, show that a falsified claim is rejected for the intended reason.

## Document the evidence

Record the tested revision, exact command, exit code and input fixture. Separate machine-checked statements, executable tests and environment assumptions. For a change to a proof boundary, include the relevant hypothesis and the example that fails without it. Link the corresponding [audit item](docs/review-v0.0.2.md) and update the guide if observable behavior changes.

Exercise public API changes from the [independent consumer](wire/src/main.rt). Keep optional tools outside the Bazel library target. Preserve existing tagged archives and pins. When documenting a package, distinguish the library source commit, the release tag and subsequent repository-only changes.
