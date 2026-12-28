# Verified nftables input profile

The optional [backend](../control/backend.go) implements [nft-input-ipv4/v1](../profiles/nft-input-ipv4-v1.json). The [Rattle library](library.md) has no dependency on it.

## Check a snapshot

Use the [pinned toolchain](verification.md#verify-locally) from the repository root. The [running example](../examples/backend-running.json) is a complete numeric JSON listing from an isolated namespace with an empty ACL installed.

```sh
.work/acl backend -generation 1 examples/current.json examples/approved.json \
    examples/operator.json examples/backend-running.json
```

Expect PASS (exit 0). Substitute `examples/candidate.json` for the candidate to get FAIL (1). Insert `-budget 1` before the paths for UNKNOWN (2). Any other exit or incomplete output also blocks application. The CLI produces an audit report. It has no installation command and accepts no serialized grant.

## Exact profile

The caller must supply the entire output of `nft -nj list ruleset` for an exclusively controlled namespace, plus a trusted positive generation number. Supplying an excerpt cannot establish exclusivity. The permitted configuration has exactly one IPv4 table, one input filter chain at priority zero with a drop policy, an initial visible-fragment drop, ordered TCP, UDP or ICMP rules, and an unmatched-packet counter. Each ACL rule has the comparisons, counter and terminal verdict in the [documented order](linux.md#supported-transaction).

The importer rejects unsupported objects, ambiguous handles, missing fields, duplicate JSON keys, additional expressions, policy drift and mismatches with the current ACL. The verifier assumes a complete IPv4 header at input. Fragmented packets with a visible fragment offset or More Fragments bit hit the initial drop. The AnTT correspondence theorem covers the unfragmented model. Earlier reassembly and raw packet parsing are outside that proof.

Do not use this profile for IPv6, interface matches, multiple hooks, forwarding, stateful expressions, translation, route selection, marks, sets or other tables. The extended research profiles have their own scope. Their results cannot produce this approval.

## From evidence to a single transaction

1. Under exclusive control, snapshot the generation, current ACL, candidate, protected constraints and full running ruleset. Keep a known-good rollback batch. The operator controls the profile and constraints.
2. Set `live := control.LiveFiles{Files: files, Running: runningPath, Generation: generation}`. Call `approval, err := control.VerifyLive(ctx, root, live, budget)`. Stop on every error. On success, retain the exact bytes from `report := approval.Report()`.
3. For PASS, reread all four inputs and the generation while retaining the writer lock. Call `batch, err := approval.Consume(ctx, fresh, report)` with an updated `control.LiveFiles`. This checks the report, inputs, profile, model, compiler, transaction and saved proofs. Only one caller can obtain the batch. An unsuccessful attempt also consumes the approval.
4. The caller owns the atomic submission of that exact batch, readback and recovery. Use `control.CheckReadback(batch, listing)` on a fresh complete listing before acknowledging success. If the application outcome is unknown, reconcile it with live state before retrying. A new verification is required after any change or failed attempt.

The generation is an external monotonic fence. The caller supplies authenticated snapshots and must prevent a race between the last read and commit. The digest includes handles and counters, so even a counter increment before consumption invalidates the snapshot. A report is not a signature. The process, operator, compiler and proof workspace must be trusted. The in-memory approval does not provide a distributed lock or defend against code execution in that process. The existing [Go API](linux.md#go-control-plane) retains its original contract and does not consume this profile's grants.

## What is proved

[Backend.antt](../checks/proofs/Backend.antt) lowers normalized comparison blocks to the [hook execution model](execution.md). Structural induction connects each first-match verdict to the input chain. The generated binding checks that the independently decoded running table and proposed batch have the submitted rule sequences. The `compose` theorem then transfers preservation of all three policy invariants to the **executed** old and new programs on every valid IPv4 packet. The JSON decoder, fragment guard interpretation, executable toolchain and Linux kernel remain trusted.

The [test matrix](../control/backend_test.go) covers reordering, lossy imports, mutations, budget exhaustion, stale generations, changed kernel state, missing proofs, concurrent consumption, rejected batches, replacement, independent readback and rollback. Run `scripts/verify.sh --netns` to include it and the [larger regression fixtures](scaling.md).

The [roundtrip fixture](../control/backend_test.go) separately checks a failed batch and recovery using a listing captured in another namespace. The [single-writer test](../control/live_test.go) keeps both reads and all transactions in one namespace.

## Limits

Each policy or operator file is limited to 1 MiB. The table decoder accepts at most 4 MiB, 1,024 ACL rules and the fixed envelope. The combined rule limit is 2,112, the leaf limit is 2,048 and the proof timeout is 90 seconds. The default budget is 1,000,000 units, configurable up to 10,000,000. A limit can be reached before the maximum rule count.

## Contract for an external writer

For `nft-input-ipv4/v1` the consumer owns the entire namespace and the revision counter. Keep its exclusive writer lock from the first listing until recovery or successful readback. Record the generation, current policy, candidate, protected inputs, exact listing, approval report, batch digest and a trusted rollback plan together.

1. Read the complete ruleset, verify it with `VerifyLive` and stop on any rejection. Keep protected inputs under operator control.
2. Refresh the full listing from the same namespace. Confirm the generation under the same lock. Call `Consume` once with the current inputs and the original report. Discard the grant on any failure.
3. Submit exactly the returned bytes in one nftables transaction. Read the whole ruleset again and require `CheckReadback` to succeed before publishing the new revision. Advance the generation on state changes, including rollback.
4. If submission has an unknown outcome, keep the lock and compare live state to both expected policies. Never spend a grant twice. On a confirmed mismatch use the authorized recovery procedure, verify the restored rules and report any unresolved drift. Rollback restores policy semantics. Handles and counters can change.

[TestSingleWriter](../control/live_test.go) keeps one isolated child alive through snapshot, recheck, replacement and rollback. The child alone writes to nftables. Its parent checks the original unauthorized UDP witness and then verifies the same candidate with an explicit exception. At every stage the child compares the Go reference decision with delivery and the expected counter increment on ports 42000 through 42003. This covers both ends of the permitted interval, both adjacent misses and the reported witness. The rollback plan is the original empty ACL under implicit deny.

The fixture tests the contract under exclusive ownership. A deployment must supply its own authenticated generation store, crash recovery and writer fencing. Automatic acceptance of counter-only drift remains outside this profile.
