# Rattle ACL Engine on Linux

[Verification guide](verification.md) · [Roadmap](../ROADMAP.md)

## Supported transaction

The target is one dedicated nftables table, `ip rattle_acl`, containing a single input filter chain named `incoming` at priority 0. Its default policy is drop. The batch destroys that table if present and creates the replacement in the same transaction. The test harness uses a disposable loopback-only namespace. Never point it at a live firewall.

Each [input ACL](verification.md#offline-semantic-comparison) is a closed list of ordered, stateless IPv4 predicates. Only TCP, UDP and ICMP are supported. TCP and UDP have two inclusive port intervals. ICMP has no port, type or code selector. The input parser rejects extra attributes, unsupported protocols and malformed fields before generating a ruleset. This excludes state tests, NAT, fragments, interfaces, forwarding and routing directives. IPv6 traffic is outside this IPv4 table.

An initial drop rule rejects a visible IPv4 fragment offset or More Fragments flag before transport matching. A packet reassembled earlier in the stack may no longer carry that information. The model assumes complete headers at the input hook. It cannot establish what arrived on the physical wire.

One source rule becomes one rule with address tests, protocol-specific comparisons, a counter and a terminal accept or drop. The final counter observes unmatched packets. Per-rule indices in ACL reports exclude the fragment guard and the final counter.

## Produce a checked transaction

Use the [pinned toolchain](verification.md#verify-locally) at the project root.

```sh
.work/acl verify examples/current.json examples/approved.json examples/operator.json
```

Only a checked operator PASS emits a base64-encoded JSON batch. The command never installs it. It uses the same candidate bytes as the proof. An equivalence check, FAIL or UNKNOWN cannot supply a transaction.

The [renderer](../control/render.go) computes addresses and inclusive endpoints from numeric intervals. A [second implementation](../control/batch.go) renders the original fields independently and compares the resulting bytes. It checks table identity, replacement commands, chain policy, fragment guard, addresses, protocols, ports, order and verdicts. Even a change to an otherwise redundant rule must be rejected. The accepted JSON batch must also have exactly the canonical bytes. The [negative controls](../control/verify_test.go) mutate each kind of field.

## Kernel checks

`scripts/verify.sh --netns` loads the empty policy, the approved 131-rule EDGE-IN policy and the network fixtures inside a fresh namespace. The decoder checks the numeric kernel listing after each replacement, accounting for kernel handles and counter values. UDP delivery and counters are compared with the verified indexed Rattle probe. TCP connection attempts and ICMP echo requests exercise a management address and a guest address. The guest denial precedes a broader permit. Reverse traffic has explicit rules because the ACL has no connection state.

The [live approval tests](backend.md#contract-for-an-external-writer) also compare TCP and ICMP counter changes with first-match event numbers in both exact and monotone-counter mode. Each case checks an explicit deny, implicit deny and a permit with a separate response rule, then restores the empty policy.

AnTT checks the normalized model and its binding to the submitted inputs. Translation checks, JSON decoding and kernel experiments are separate evidence. They do not constitute a formal proof of Linux, nftables or arbitrary rulesets, nor do they establish end-to-end reachability.

## Go control plane

The [Go adapter](../control/verify.go) constructs both AnTT inputs in Go and invokes the [pinned toolchain](../scripts/toolchain.sh) directly. See [Go commands](go.md) for the supported profile. It has no external module dependencies. Use a trusted checkout and toolchain. Supply regular local files under the control of the operator for the running ACL and constraints. The agent may supply the candidate. The adapter opens inputs in nonblocking mode and checks the resulting descriptor before reading. It rejects FIFOs and devices. A cancelled context stops verification and terminates the temporary build process group. Kernel I/O on a stalled filesystem can still delay cancellation.

```go
files := control.Files{Current: running, Candidate: proposed, Operator: constraints}
approval, err := control.Verify(ctx, checkout, files)
if err != nil {
    return err
}
// Under the writer lock, resolve the current paths again before use.
batch, err := approval.Transaction(liveFiles)
if err != nil {
    return err
}
```

The returned `batch` is an independent copy. This package has no apply operation. Hold a single writer lock from the live-state check through any application. Verify that the active kernel table still corresponds to the running ACL. A running file alone cannot establish kernel state.

| Field | Required value |
| --- | --- |
| `schema`, `status` | `rattle-acl-engine/v1` for `Approval.Receipt()`, `rattle-acl-engine/v2` for `ReceiptV2()` and the CLI, `PASS` and successful AnTT verification |
| `spec_sha256`, `coverage_sha256`, `input_model_sha256`, `packet_sets_sha256` | Additional model pins in [v2 verification reports](go.md#verification-reports) |
| `input_sha256` | SHA-256 of the exact current, candidate and operator bytes |
| `binding_sha256`, `certificate_sha256` | SHA-256 of the two checked AnTT files under `.work/` |
| `ruleset`, `ruleset_sha256` | Base64 of the checked transaction and SHA-256 of its decoded bytes |

Go reads each file once, hashes the exact bytes and retains them for the numeric model, independent input binding and transaction reconstruction. This avoids changes in how a symlink followed by `..` resolves. Supply the three files from one coherent revision. Reading three paths does not provide an atomic snapshot of concurrent writers.

The adapter checks the canonical JSON envelope, the three input hashes and the proof files. The [renderer](../control/render.go) projects the checked numeric rules. A [separate Go implementation](../control/batch.go) constructs the expected v1 batch from the candidate bytes captured before verification. The entire returned transaction must match byte for byte, including command order, default deny, fragment guard, port endpoints and counters. This comparison rejects an unrelated or empty transaction even with a matching digest. An empty ACL still requires the complete default-deny table. Go returns only the original checked bytes.

FAIL and UNKNOWN leave no usable approval. A `*control.Rejection` carries a checked FAIL report only when all three hashes match. UNKNOWN carries a reason without a counterexample. A malformed or mismatched FAIL returns an error without forwarding the witness. The digests identify content. They do not authenticate an arbitrary report. Never take a PASS from an untrusted process.

`Verify` uses 1,000,000 units. An operator can use `control.VerifyWithBudget(ctx, checkout, files, 5_000_000)` for the 1,024-rule EDGE-IN fixture. The range is 1 through 10,000,000. The adapter never raises the budget automatically. Keep that choice outside the candidate document.

## Reproduce the Go and rollback tests

Use Go 1.22 or newer and the Linux [verification prerequisites](verification.md#verify-locally). Run `./scripts/verify.sh` first to build the wire probe. Use `./scripts/verify.sh --go` to repeat vet and the Go suite with this probe. Both `--go` and `--netns` require QEMU and check the five guest power cuts. The full command below includes the library and extended network checks. A separate suite lock protects the handoff of the proof lock to the Go verifier.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
./scripts/verify.sh --netns
```

The run invalidates its previous completion marker before testing. It publishes `.work/full-e2e.sha256` atomically after verifying the inputs were stable and all required tests passed, including `TestLocalVerifier`, `TestEdgeRollbackAndBudget` and [`TestRecoveryConsumer/power-cut`](backend.md#recovery-tests). The marker covers the source manifest, proof manifest and full Go log. The suite requires a separate PASS for each interruption point, both with a writer process and with the guest. A skipped integration test leaves no completion marker.

The [integration test](../control/verify_test.go) sends the exact bytes returned by Go to an [isolated Go test process](../control/kernel_test.go). The harness checks the approved fixture, then injects a missing chain into the final command of a test-only batch. The rejected batch must leave the old table and handles intact. A valid replacement must pass kernel readback. Restoring the saved default-deny batch must recover the previous ACL semantics. Counters and kernel handles can change on successful replacement.

The second fixture starts with 128 rules, checks that a failed batch leaves those rules and handles intact, reads back the 131-rule candidate and restores the complete 128-rule baseline. It also checks budget exhaustion and an explicit higher budget on the 1,024-rule fixture. These tests cover a disposable table and leave host policies unchanged.
