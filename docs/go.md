# IPv4 verification from Go

The [control module](../control/go.mod) and its CLI use the Go standard library. The standalone [Rattle package](library.md) remains independent. It has no Go dependency.

## Commands

Use Linux and Go 1.22 or later. Run the examples at the root of a trusted checkout. Build the command once and reuse that binary.

```sh
mkdir -p .work
(cd control && go build -trimpath -o ../.work/acl ./cmd/acl)
.work/acl diff examples/current.json examples/candidate.json examples/operator.json
```

The first example deliberately exits 1. The diagnostic result has `kind: diagnostic` and no approval status. For proofs, set up the [pinned Rattle toolchain](verification.md#verify-locally) and a populated offline Bazel cache.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
.work/acl verify examples/current.json examples/approved.json examples/operator.json
.work/acl equivalent examples/approved.json examples/split.json
.work/acl verify -budget 1 examples/current.json examples/approved.json examples/operator.json
```

The last command intentionally returns UNKNOWN. Place flags before the input paths. The default work budget is 1,000,000 units and the maximum is 10,000,000. Use `-root DIR` to select the trusted proof checkout. Input paths are resolved in the caller's working directory.

| Command | Exit 0 | Exit 1 | Exit 2 |
| --- | --- | --- | --- |
| `diff` | Diagnostic completed with no invariant violation | Diagnostic found a violation | Inconclusive |
| `verify` | PASS with a checked v1 receipt | FAIL with checked witness and binding | UNKNOWN |
| `equivalent` | EQUIVALENT | DIFFERENT with a checked witness | UNKNOWN |

Only a successful call to `control.Verify` or `control.VerifyWithBudget` produces the Go approval type. Never authorize from a diagnostic exit code, a missing report or JSON supplied by an agent. The CLI writes JSON to stdout and has no apply operation. The [handoff contract](linux.md#go-control-plane) requires an external writer lock and reconciliation with the live configuration.

## What runs

1. The [reader](../control/verify.go) snapshots three regular files, each at most 1 MiB. The [strict parser](../control/policy.go) rejects duplicate keys, unknown fields and invalid suffixes. ICMP cannot carry port fields. Only the [stateless IPv4 domain](verification.md#packet-model) is supported.
2. [Compare](../control/diff.go) streams disjoint cells. It counts volume with arbitrary precision, reports full and partial shadowing, and replays selected witnesses against both original lists and all constraints. A failed scan discards partial results. These counts and bulk labels are diagnostic.
3. The [proposal](../control/partition.go) searches for counterexamples before building at most 2,048 positive leaves. For equivalence the exceptions and forbidden lists are empty and the required set is the entire current policy. A partial tree cannot certify a change.
4. The [generator](../control/terms.go) emits the normalized numeric certificate and independently decodes the original snapshots for an AnTT input binding. The [checker](../control/checker.go) takes the shared workspace lock, creates a fresh target, invokes the pinned toolchain, checks the inputs again, requires theorem and typing outputs and stores both checked documents by SHA-256. The build client has a 90-second timeout.
5. On PASS the [numeric renderer](../control/render.go) and the [raw candidate projection](../control/batch.go) must produce identical nftables transaction bytes. Only then can the caller obtain an approval. The optional [generation-bound backend](backend.md) has a different contract. The Go approval can be reused while all three file digests match.

AnTT checks the modeled claims and their input bindings. The host, parser, projection into proof syntax, compiler, checker, nftables translation and kernel remain trusted or tested components. The verifier still uses Bash, Bazel and Rattle. There is no embedded proof checker in the Go executable.

## Verification

```sh
scripts/verify.sh --go
(cd control && go test -run '^$' -bench BenchmarkCompareEdge -benchmem -count=3)
scripts/verify.sh --netns
```

The first command runs vet, unit tests, AnTT checks and [kernel transactions](../control/kernel_test.go) without the Python harness. It requires user and network namespaces, `unshare`, `ip`, `ping` and `nft`. The [traffic test](../control/traffic_test.go) checks permitted and denied TCP, UDP and ICMP and confirms a counter increment at the expected rule. The tests exercise a rejected batch, kernel readback, successful replacement and rollback for 0 → 1 → 0, 0 → 9 → 0 and 128 → 131 → 128 rules. The 1,024-rule example first exhausts the default budget, then succeeds with an explicit 5,000,000-unit budget.

The benchmark measures the Go semantic comparison of normalized inputs. The generator and policy sizes are fixed in the test. These timings say nothing about per-packet Rattle classification. The full command also runs the previous proof and reference suites, including Python. Only the full command writes the full E2E receipt.

## Remaining work

The Python reference stays available for differential checks. Single-rule shadow certificates, generation-bound approval, extended network models, archive tooling and the original full test harness still use Python. They each need an equivalent replacement and regression evidence before retirement. The Go comparison does not authorize rule deletion. A proposal to remove rules still needs an equivalence check on the final ACL.
