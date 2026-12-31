# Verified nftables input profile

The optional [backend](../control/backend.go) implements [nft-input-ipv4/v1](../profiles/nft-input-ipv4-v1.json). The [Rattle library](library.md) has no dependency on it.

## Check a snapshot

Use the [pinned toolchain](verification.md#verify-locally) from the repository root. Set `RATTLE_ROOT` to an absolute path before starting the process. Verification and consumption in both modes reject a relative path because the checker and the caller can have different working directories. Live verification resolves symlinks before following parent components and passes the resolved root to the proof process. Consumption resolves the path again and rechecks the digest. A resolved path containing a carriage return or newline is rejected. The build script hashes compiler bytes via standard input. Keep the compiler and its environment immutable throughout. See [gateway requirements](gateway.md).

Both live APIs [reread the current, candidate, operator and running files](../control/live_drift_test.go) after proof checking. If any bytes changed, verification returns UNKNOWN without a grant or a violation witness. Even a counter increase changes the snapshot at this stage. The counter mode allows a refresh only at consumption. A change reversed between reads can escape detection. Keep the writer lock throughout.

The live APIs also resolve the project checkout before constructing component and proof paths. For example, `link/..` selects the parent of the link target. Hold the writer lock and keep the caller path and resolved directory stable until consumption. Both exact and counter grants check that each path still names the same directory. A changed target spends the grant without returning a batch, even when all files match. The directory identity stays in memory. A saved report can be rechecked in an equivalent checkout and never authorizes a transaction by itself. See the [checkout tests](../control/checkout_test.go).

The [running example](../examples/backend-running.json) is a complete numeric JSON listing from an isolated namespace with an empty ACL installed.

```sh
.work/acl backend -generation 1 examples/current.json examples/approved.json \
    examples/operator.json examples/backend-running.json
```

Expect PASS (exit 0). Substitute `examples/candidate.json` for the candidate to get FAIL (1). Insert `-budget 1` before the paths for UNKNOWN (2). Any other exit or incomplete output also blocks application. The CLI produces an audit report. It has no installation command and accepts no serialized grant.

### Policy rejections

On a checked policy violation both live APIs return a `*control.Rejection` with code 1 and no grant. The CLI emits the exact-mode report. The `rattle-nft-rejection/v1` JSON keeps the original `violations`, input hashes, proof paths and model digests. Readers that reject unknown fields must accept the additional audit fields before upgrading.

| Field | Meaning |
| --- | --- |
| `snapshot.generation` | Trusted positive generation for this attempt |
| `snapshot.input_sha256` | Digests of current, candidate, operator and the complete raw running listing, identical to the top-level `input_sha256` |
| `comparison` | `exact/v1` for `VerifyLive` or `monotone-counters/v1` for `VerifyLiveCounters` |
| `snapshot.namespace` | Trusted namespace identifier, present only for counter comparison |
| `components` | Profile, compiler and source digests captured for verification |
| `proof_sha256` | Binding and certificate digests for the policy violation |

The checker validates the policy witness. The caller must authenticate the snapshot and keep the toolchain stable. The [rejection tests](../control/backend_test.go) distinguish two generations and two namespaces and check for changed proof inputs. FAIL carries no transaction or transaction digest. Missing evidence or component drift prevents a checked rejection. UNKNOWN has no witness.

## Recheck a backend report

Save the original four files and the complete approval or rejection JSON. Supply the trusted generation independently. For the exact comparison use

```sh
.work/acl backend -generation 1 examples/current.json examples/approved.json \
    examples/operator.json examples/backend-running.json >.work/decision.json
.work/acl recheck -generation 1 backend examples/current.json examples/approved.json \
    examples/operator.json examples/backend-running.json .work/decision.json
```

For a counter report, add `-namespace ID` before `backend` using the original positive decimal namespace ID. Both commands read generations using Go integer syntax. Use decimal without leading zeros to avoid octal interpretation. For compatibility, `backend` uses the last generation supplied. `recheck` rejects repeated generation or namespace flags. In Go call [`control.RecheckLive(ctx, root, files, namespace, reportPath, budget)`](../control/live_recheck.go) with `LiveFiles.Generation` set. Zero namespace in Go selects exact mode. The CLI requires omitting the flag for that mode.

A match returns PASS (exit 0) or FAIL (exit 1). Any error, mismatch or limit returns an error in Go and UNKNOWN (exit 2) in the CLI. Each policy or operator file is limited to 1 MiB. The report and running listing are each limited to 4 MiB. Preserve the exact input bytes, including counter values. Only `CounterApproval.Consume` can accept a refreshed listing with increasing counters.

Keep the inputs, report and toolchain stable during verification. A recheck repeats the decision and compares the entire JSON object. It issues no transaction or grant. A historical PASS can still be reproduced after rollback. It says nothing about the current namespace or whether the caller consumed the original approval.

## Exact profile

The caller must supply the entire output of `nft -nj list ruleset` for an exclusively controlled namespace, plus a trusted positive generation number. Supplying an excerpt cannot establish exclusivity. The permitted configuration has exactly one IPv4 table, one input filter chain at priority zero with a drop policy, an initial visible-fragment drop, ordered TCP, UDP or ICMP rules, and an unmatched-packet counter. Each ACL rule has the comparisons, counter and terminal verdict in the [documented order](linux.md#supported-transaction).

The importer rejects unsupported objects, ambiguous handles, missing fields, duplicate JSON keys, additional expressions, policy drift and mismatches with the current ACL. The verifier assumes a complete IPv4 header at input. Fragmented packets with a visible fragment offset or More Fragments bit hit the initial drop. The AnTT correspondence theorem covers the unfragmented model. Earlier reassembly and raw packet parsing are outside that proof.

Do not use this profile for IPv6, interface matches, multiple hooks, forwarding, stateful expressions, translation, route selection, marks, sets or other tables. The extended research profiles have their own scope. Their results cannot produce this approval.

## From evidence to a single transaction

1. Under exclusive control, snapshot the generation, current ACL, candidate, protected constraints and full running ruleset. Keep a known-good rollback batch. The operator controls the profile and constraints.
2. Set `live := control.LiveFiles{Files: files, Running: runningPath, Generation: generation}`. Call `approval, err := control.VerifyLive(ctx, root, live, budget)`. Stop on every error. On success, retain the exact bytes from `report := approval.Report()`.
3. For PASS, reread all four inputs and the generation while retaining the writer lock. Call `batch, err := approval.Consume(ctx, fresh, report)` with an updated `control.LiveFiles`. This checks the report, inputs, profile, model, compiler, transaction and saved proofs. Only one caller can obtain the batch. An unsuccessful attempt also consumes the approval.
4. The caller owns the atomic submission of that exact batch, readback and recovery. Use `control.CheckReadback(batch, listing)` on a fresh complete listing before acknowledging success. If the application outcome is unknown, reconcile it with live state before retrying. A new verification is required after any change or failed attempt.

During [consumption](../control/consume_drift_test.go) both modes read the four files again after validating the evidence. The bytes must match the first read of this attempt, including the refreshed running listing in counter mode. If a read fails or the digests differ, the caller receives no batch and must obtain a new approval. These reads cannot detect a change reversed between observations or one made after the last read.

The generation is an external monotonic fence. The caller supplies authenticated snapshots and must prevent a race between the last read and commit. The default `rattle-nft-approval/v1` report binds every byte of the listing. Even a counter increment before consumption invalidates that approval. A report is not a signature. The process, operator, compiler and proof workspace must be trusted. The in-memory approval does not provide a distributed lock or defend against code execution in that process. The existing [Go API](linux.md#go-control-plane) retains its original contract and does not consume this profile's grants.

Both approval versions include `proofs/Lib.antt`, `proofs/Indexed.antt` and `proofs/Invariants.antt` in `model_sha256`. The report also includes the checkout's `.bazelrc`, `control/go.mod`, `control/live_recheck.go` and `control/recheck.go`. A [saved rejection](../control/live_inputs_test.go) missing either recheck digest fails preflight before the checker reads the policy files. The [approval input tests](../control/approval_guard_test.go) change one byte in a private copy. Preflight and consumption must reject the change. Restoring the original bytes restores the preflight result. The caller still needs a new grant. These hashes cover the listed files. They do not attest to the host configuration or prove how a binary was built.

The compiler must be a readable, nonempty regular file. [TestLiveComponents](../control/backend_test.go) changes each proof separately and checks a missing compiler and a FIFO. A failed consumption spends the grant even if the original files are restored.

## Proof storage

Keep `.work` in a trusted checkout with one writer. The directory itself must be a real directory. The verifier publishes a closed temporary file with a hard link to the final digest name, then removes the temporary name. When reusing a proof or consuming either approval, it requires a regular file owned by the effective user, with one remaining link and the expected digest.

An interrupted publication can leave a second name. Stop the writer and reconcile both names before retrying verification. The [evidence tests](../control/evidence_test.go) check that a second link blocks consumption even when the bytes still match. A failed attempt spends the grant. Obtain a fresh approval after recovery. These checks assume other processes cannot replace trusted paths during the operation.

## Optional counter comparison

For active traffic, a Go consumer can explicitly choose [`VerifyLiveCounters`](../control/counters.go). Keep the same lock and recovery procedure. Hold the network namespace open for the entire operation and obtain its trusted positive `uint64` identity, for example the inode number of that pinned namespace. Check the identity again on refresh. Never rely on a namespace name or an inode after the namespace has been released.

1. Call `approval, err := control.VerifyLiveCounters(ctx, root, live, namespace, budget)` and stop on error. Preserve `report := approval.Report()`. The schema is `rattle-nft-approval/v2`. It binds the comparison mode `monotone-counters/v1`, namespace, generation, component and proof digests, input digests and transaction digest.
2. Refresh the four inputs under the same lock. Call `batch, audit, err := approval.Consume(ctx, fresh, freshNamespace, report)`. Record `audit.VerifiedSHA256` and `audit.RefreshedSHA256` alongside the original report. They identify the raw listings once both snapshots have been captured. Every attempt spends the grant, including a failed comparison or a report from a different version. Stop on error.
3. Submit the exact returned batch once and check the new listing with `CheckReadback`. This post-installation check compares policy structure and permits new handles. Pre-commit comparison preserves handles.

Both listings must pass the complete profile decoder. The comparator masks only the numeric tokens of anonymous `counter.packets` and `counter.bytes` at the guard, each rule and the fallback. Each total is an unsigned 64-bit integer and may only stay equal or grow. Every other byte must match, including whitespace, object order, metadata, handles and counter positions. A decrease, including an observed reset or wrap, requires new verification. Two samples cannot detect a reset followed by enough traffic to regain the original value. The writer must fence counter resets and namespace replacement with a new generation.

## What is proved

[Backend.antt](../checks/proofs/Backend.antt) lowers normalized comparison blocks to the [hook execution model](execution.md). The `correct_event` theorem proves both the verdict and the single event emitted by the chain. The first match at zero-based rule index `i` emits `i + 1`, including an explicit deny. Only implicit deny emits `0`. The generated binding checks the rule sequences and event correspondence for the decoded running table and proposed batch. The `compose` theorem transfers preservation of all three policy invariants to the modeled old and new programs on every valid IPv4 packet. The JSON decoder, fragment guard interpretation, executable toolchain and Linux kernel remain trusted.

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

[TestSingleWriter](../control/live_test.go) keeps one isolated child alive through snapshot, recheck, replacement and rollback. The child alone writes to nftables. Its parent checks the original unauthorized UDP witness and then verifies the same candidate with an explicit exception. The child sends a datagram to port 42001 between verification and refresh. The v1 grant rejects the change. Two callers race to consume the v2 grant and only one receives the exact checked transaction. At every stage the child compares the Go reference decision with delivery and the expected counter increment on ports 42000 through 42003. This covers both ends of the permitted interval, both adjacent misses and the reported witness. The rollback plan is the original empty ACL under implicit deny.

[TestCounterApproval](../control/live_test.go) repeats the sequence with two identical deny rules and distinct handles. For each UDP probe in the port sweep, both tests require exactly one packet increment across the ACL rules and fallback. The Go first match identifies which counter must advance. This distinguishes the first deny from its duplicate and from a policy drop in Linux. [TestBackendEvents](../control/backend_test.go) separately checks that AnTT rejects incorrect event labels.

[TestTraffic/live-exact and TestTraffic/live-counters](../control/live006_test.go) exercise both approval modes with TCP and ICMP. Each run rejects an unsupported forward hook before verifying the isolated input table. Before apply, the child validates the exact transaction bytes and checks for listing drift. It checks the installed policy again before rollback. The parent independently checks the readback and recovery fence for both revisions.

| Source | Expected TCP event | Expected ICMP event |
| --- | --- | --- |
| `127.0.0.3` | 1, first of two identical denies | 5, first of two identical denies |
| `127.0.0.4` | 0, implicit deny | 0, implicit deny |
| `127.0.0.2` | 3, permit with response at 4 | 7, permit with response at 8 |

Each request permit overlaps the preceding denies. The probes compare delivery with Go and require packet and byte increases only at the expected events. ICMP contributes one packet per matching direction. TCP may add retries and teardown packets. After rollback the formerly permitted source must hit the fallback for both protocols.

The [negative cases](../control/counters_test.go) combine genuine traffic with altered fields, reordered rules, bad totals, changed operator or policy inputs, stale generation, a different namespace or damaged proof evidence. Each consumes a separate grant and returns no transaction. `TestCounterMask` exercises unsigned limits and escaped JSON keys. A deployment must supply its own authenticated generation store, crash recovery and writer fencing.

## Uncertain transaction outcomes

Under the exclusive writer lock, retain the refreshed numeric listing and the exact transaction returned by a successful consumption. Before applying it, call [NewReadbackFence](../control/backend.go) with the trusted namespace identifier, the current generation and those two byte slices. Equal policies cannot be distinguished this way.

For a recoverable replacement, save the fence, previous listing, transaction and independently authorized rollback batch together in the writer's authenticated journal. Check the saved bytes before submission with `fence.CheckRecovery(namespace, generation, previous, tx, rollback, listing)`, using the complete refreshed listing for `listing`. Require `previous` and no error. The rollback must be the canonical batch for the previous rules in their original order. Supplying a listing as the rollback, changing the batch's whitespace or substituting the candidate fails. Retain the writer lock and keep the inputs stable.

Decode a saved fence with `json.Unmarshal` into a fresh `ReadbackFence` and stop on any error. The decoder accepts an object of up to 4 KiB with exactly four fields. Bound the entire record before decoding. Go strips surrounding whitespace before passing the object to the decoder. It requires positive unsigned 64-bit `namespace` and `generation` values and distinct lowercase SHA-256 digests in `previous_sha256` and `transaction_sha256`. Duplicate fields, alternate capitalization, missing fields and extra fields fail. Always authenticate the record separately.

If the response is lost, recover the same lock, authenticate and reload the journal and obtain a fresh full numeric listing. Before advancing the generation, call `CheckRecovery` again with the fresh listing. The underlying `fence.Observe(namespace, generation, previous, tx, listing)` validates both saved digests and identifies the installed rules. `CheckRecovery` also validates the rollback against the saved previous listing, even when the candidate is live. A third policy, damaged checkpoint, wrong namespace, changed generation or ambiguous match returns an empty result and an error. Stop on error.

The results `previous` and `candidate` identify the installed policy only. Handles and counters may have changed. Neither result authorizes a retry or rollback. If recovery is authorized, verify the restored listing before publishing the new generation. The writer must prevent identity reuse, authenticate the generation across restarts and independently confirm management access.

[The isolated writer](../control/live_test.go) withholds the apply response and leaves the candidate installed. The parent requests a fresh listing. A new reader process receives the listing and trusted generation, reads the checkpoint from temporary files and checks the rollback with no access to the original in-memory approval. The namespace owner checks that the candidate is still installed before restoring the previous policy. That test keeps the original writer alive throughout.

## Recovery tests

The [external Go test package](../control/consumer_test.go) exercises a consumer of the public API without adding an installation API to the engine.

The example consumer limits the entire serialized journal to 1 MiB, including base64 expansion. It reopens, verifies and decodes the saved record before submitting a batch. `TestRecoveryJournal` accepts the exact limit and rejects one extra byte. A valid 819,200-byte listing alone exceeds the journal budget once encoded, so `TestRecoveryConsumer` checks rejection before submission. Injected failures during a partial write, file sync, rename or directory sync all prevent submission. After each fault the supervisor checks the original table and rule handles, then probes both services and requires their counters to advance. A retry with the spent approval fails. A visible record after a failed directory sync blocks a second write until the writer resolves it.

1. **Handoff.** A supervisor provisions a test baseline. A writer locks a private file and exports a full numeric listing. The consumer protects TCP port 2222, removes access to port 2223 and calls `VerifyLiveCounters`. A new connection advances counters. The consumer checks both listing digests at `Consume` and forwards the exact bytes to the writer. After the supervisor confirms the baseline by readback, a second `Consume` must reject the spent approval without returning another transaction.
2. **Writer death.** The supervisor tests lock contention and sends SIGKILL at five points in separate runs. It waits for writer exit and reacquires the same lock in the same directory. The two [early interruptions](#interrupted-journal-creation) precede directory sync. The other three occur after directory sync but before submission, after submission but before readback, or after readback but before confirmation. The supervisor checks an independently computed digest and rejects a changed checkpoint or generation. For the interruption after sync, previous rules and handles must survive counter changes. Fresh readback must identify the candidate for both interruptions after submission. Recovery never resubmits the candidate.
3. **Interrupted rollback.** In an additional run the supervisor retains the lock and kills the recovery worker after rollback submission and before readback. Both TCP services must respond. A fresh observer checks the saved digest, boot ID, namespace, generation and live rules without repeating rollback. Handles must stay fixed while both service counters advance.
4. **Independent TCP path.** A [peer process](../control/management_test.go) in another network namespace opens a new connection and checks a fresh challenge on each attempt. Both listeners stay open. The baseline permits ports 2222 and 2223. Under the candidate, port 2222 must respond and port 2223 must time out while the default drop counter advances. In the `after-readback` run a false static neighbor entry also redirects replies to an unused MAC address. The port 2222 connection must time out while the permit counter advances and the router reports a new half-open connection in `SYN-RECV`. Deleting only that entry must restore the exchange under the same ACL. Both ports must respond again after rollback.
5. **Virtual power cut.** The [guest test](../control/power_test.go) repeats all five interruption points with separately verified offline fixtures and a new ext4 volume per case. The host kills the emulator without guest shutdown. A second boot on the same disk starts with empty rules. A power cut before directory sync may leave the journal directory empty. A surviving temporary file is possible at either early interruption, and a renamed file is possible only after rename. After directory sync the checkpoint is mandatory. The test checks every surviving record against the saved digest and rejects the old boot identity even when the test simulates namespace number reuse. It installs only the cold-start baseline from the initramfs and checks both services. Both boots use an isolated network namespace with no external NIC.

The test supervisor and the host running the emulator are trusted. The digest detects changed bytes against their retained copy. It cannot authenticate a journal by itself. The consumer checks the boot ID separately from `ReadbackFence`. The peer checks TCP service reachability, without authenticating an administrative session. The power test covers abrupt guest termination with direct disk I/O. Physical controller failure, host power loss and deployed recovery procedures require [target-specific tests](gateway.md#remaining-platform-tests).

### Interrupted journal creation

After a successful rename and directory sync, the [example consumer](../control/consumer_test.go) expects a single `pending` journal. A remaining `pending.tmp` makes the outcome ambiguous, even if both names contain the same bytes. The consumer preserves both entries and refuses submission and reload. Its supervisor must reconcile the state before another attempt.

The [restart fixture](../control/recovery006_test.go) requires a supervisor that witnessed the writer stop before submission. A filename alone cannot establish this. After file sync but before rename, the expected record is `pending.tmp`. After rename but before directory sync, it is `pending`. No submission may occur at either barrier.

Under the recovered lock, a fresh observer verifies the digest, boot, namespace, generation, rollback batch and previous policy. It also checks that handles match and no counter decreased. It archives the record, syncs the directory and reads the archive back. A second observer must reach the same result without submitting anything. Empty, truncated, changed or conflicting records and filenames inconsistent with the witnessed barrier block a new write and remain available for investigation.

The original grant stays spent. The example obtains a new grant at the next generation, refreshes the listing after traffic to both services, submits once and checks the candidate and rollback. Port 2222 must remain accessible. New connections to port 2223 must time out under the candidate and succeed again after rollback. The archived checkpoint must still match the original digest.
