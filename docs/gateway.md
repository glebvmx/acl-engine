# Checking a gateway policy

[Input profile](backend.md) · [Go verifier](go.md) · [Readiness checklist](roadmap-v0.0.4.md)

Use the verifier offline first. A PASS answers a question about the submitted packets and policy. It cannot establish that a gateway exports the entire configuration, preserves the management path or installs the checked bytes.

## Define what crosses the boundary

Keep the running policy A, candidate B and operator policy under separate authority. The proposing agent may supply B only. Authenticate the origin, revision and raw bytes of each snapshot. The operator specifies allowed exceptions E, required management traffic M and forbidden traffic F. Require all three conditions.

- Every newly permitted packet belongs to E. With empty E, only equivalent or narrower access is possible.
- Every packet in M remains permitted. This also catches a gap already present in A.
- No packet in F is permitted, including existing access and any overlap with E.

For a stateless IPv4 input comparison, preserve order, first-match decisions, inclusive port endpoints and the mapping from each zero-based index to its source rule. Preserve the final action. If projecting an accept default for a diagnostic comparison, make that decision explicit for each supported protocol. A missing terminal rule means deny. Never use such a projection to authorize a live replacement.

A host with interface-specific rules needs separate coverage for every ingress class, including loopback and unlisted interfaces. Do not merge those classes into one ACL. Check the return path and establish a fresh administrative session from an independent endpoint. An existing session may survive when new connections fail. An input-only witness says nothing about output, forwarding, translation, connection tracking or route selection.

[Gateway tests](../control/gateway_test.go) use synthetic snapshots. A host exception for HTTPS permits one destination. Widening it to a subnet fails. A specific deny before a broad SSH permit preserves isolation. Reversing the rules produces a witness at index zero. Both live modes reject changes to the table name, family, policy, hook and priority in the [reference listing](../examples/backend-running.json). Any configuration outside the [exact profile](backend.md#exact-profile) requires UNKNOWN and no transaction. Never filter a complete listing to make it fit.

## Requirements for an external writer

1. **Preflight.** Pin the compiler, checker, model and adapter revisions. Bound input size, verification work, time, memory and subprocess lifetime independently. Run with no installation privileges. Reject missing evidence, invalid witnesses, cancellation, exhaustion, unsupported input and unexpected exits. Only a checked PASS may advance.
2. **Protect the commit.** Authenticate the namespace and generation. Serialize all writers, including rollback. Recheck the full running listing, candidate, operator constraints and component digests under the lock. Fence resets and changes away and back with a monotone generation. Consume once using the [writer contract](backend.md#contract-for-an-external-writer). Never reconstruct a grant from a log or CLI response.
3. **Apply and observe.** Save an authenticated recovery checkpoint before submitting the exact atomic batch. Keep the lock through readback and generation update. On a lost response, compare the kernel listing, journal and durable state with both revisions before any retry. Stop on an ambiguous result.
4. **Confirm or recover.** Require independent reachability probes and explicit confirmation bound to that revision and deadline. On timeout or failed checks, restore the checkpoint through the protected writer and verify both policy and management reachability. Recovery must work without the agent, verifier or log exporter.

## Recovery in the test environment

The [recovery tests](backend.md#recovery-tests) interrupt a writer at five points from checkpoint creation through readback. A separate guest test repeats each interruption with a power cut and a second boot. When the supervisor witnesses an interruption before directory sync, it checks the [journal and live state](backend.md#interrupted-journal-creation) twice and obtains a fresh grant before a new operation. An isolated TCP client also tests a return-path failure while the ACL still matches. The test supervisor controls the fixture and its independent rollback authority.

## Remaining platform tests

The [namespace tests](linux.md) exercise isolated Linux behavior. Each target still needs an authenticated exporter and independent comparison with its installed rules. Exercise stale authority, a competing writer, changed operator policy, loss of the reverse path, process death between apply and persistence, reboot before confirmation, damaged checkpoints and a full journal. Test containment under load and restrict access to packet evidence. Until these tests and the platform's own review pass, keep the integration advisory and outside the commit path.
