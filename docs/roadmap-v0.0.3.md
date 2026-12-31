# rattle_net_acl v0.0.3 roadmap

[Verification review](review-v0.0.3.md) · [Original milestones](../ROADMAP.md) · [Evidence and reproductions](review-v0.0.2.md#follow-up-review) · [Current package](library.md)

**15 of 15 checks passed.** Four changes to the optional verifier and tools follow from the [reviewed commit](https://github.com/glebvmx/rattle-acl-engine/commit/6c4968c7b8a4966c997aa2d66ba3adaa43d016a3). The implementation and measurements are linked below. The [verification record](review-v0.0.3.md#acceptance-evidence) covers all three end-to-end checks. The standalone Rattle package stays at 0.0.2. Keep Go tooling and Linux integration outside the package. A future package publication needs its own source change and release decision.

| Order | Priority | Outcome | Acceptance example |
| --- | --- | --- | --- |
| [A](#a--live-counters) | P1 | Allow normal traffic during verification under an explicit comparison mode | One changed counter, one successful consumption |
| [B](#b--batch-removal) | P1 | Check the actual proposed deletion set | Removing two individually redundant denies opens a flow |
| [C](#c--replay) | P2 | Keep a checked failure reproducible across repeated replay | Three consecutive checked failures on unchanged inputs |
| [D](#d--partition-memory) | P2 | Measure simultaneous temporary storage | Separate peak live bytes from total allocations and leaf count |

A and B guard decisions a consumer might act on. C and D can proceed independently. See [counter tests](../control/counters_test.go), [removal tests](../control/removal_test.go), [replay tests](../control/cmd/acl/replay_test.go) and [storage measurements](scaling.md#peak-partition-storage).

## A · Live counters

[Current contract](backend.md#contract-for-an-external-writer) · [Snapshot code](../control/backend.go) · [Isolated writer](../control/live_test.go)

- [x] **A1** Keep byte-exact v1 consumption as the default. Introduce a separately versioned, explicit comparison mode. Bind the chosen mode to the approval. Validate both complete listings before comparison. Retain both raw digests for audit. Compare all other bytes exactly after masking only the numeric values of validated anonymous `counter.packets` and `counter.bytes` fields in the supported positions. Keep handles, metadata and counter locations.
- [x] **A2** Repeat the [UDP experiment](review-v0.0.2.md#follow-up-review) with separate grants for each mode. Under one writer in one namespace, advance a counter between verification and refresh. Require v1 to refuse and the new mode to deliver the exact checked batch once. Check concurrent and repeated consumption, atomic install, fresh readback and rollback. Bind the approval to a trusted namespace identity and the pre-commit generation.
- [x] **A3** Reject missing, duplicate, negative, fractional, overflowing or decreasing totals, including a reset or wrap. Start with a genuine increment and then change just one handle, swap identical rules with distinct handles, change a predicate, verdict, table, generation, candidate or operator input. Each case must consume the grant without returning a batch. Reject changed proof evidence and cross-version reuse. Keep structural readback separate from the pre-commit comparison.

## B · Batch removal

[Exact deletion](../checks/proofs/Removal.antt) · [Go API](go.md#batch-removal) · [Single-rule proof](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) · [Access equality](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/PacketSets.antt) · [Checked comparison](../control/verify.go)

- [x] **B1** Accept one original ACL and a nonempty set of distinct zero-based original positions. Reject duplicates and out-of-range positions. Construct the final list in one pass, preserving survivor order. Bind the original digest, canonical sorted removal set, final digest and old-to-new map to one result. Use `null` for a removed rule.
- [x] **B2** Check in AnTT that the submitted final list is exactly the requested subsequence and that surviving positions are mapped correctly. Require a checked equality of permit sets between the original and final ACLs before recommending the batch. For a difference return a replayable packet with both actions and winning indices. An invalid request, timeout, budget failure, or changed input, set, map or proof yields no recommendation.
- [x] **B3** Use the [two-deny example](review-v0.0.2.md#follow-up-review). Removing position 0 gives `EQUIVALENT` with map `[null,0,1]`. Removing positions 0 and 1 gives `DIFFERENT` with an added permit. Also remove both identical permits from a two-rule ACL and require a lost permit with implicit deny. Test that an equal-access substitution with the wrong survivor map fails. Keep this operation read-only. An actual change still needs a separate operator check.

## C · Replay

[Profile](profile.md) · [Report construction](../control/models.go) · [Witness validation](../control/profile.go)

- [x] **C1** Preserve exactly the current, candidate and operator byte digests in `input_sha256` for both profile and replay output. If recorded, keep parent-report provenance separate. Never silently drop arbitrary extra identity keys. Document how to recover from older four-digest reports by starting from the original FAIL.
- [x] **C2** Exercise both `Inspect` and the public CLI with the [rejected profile](../examples/profile-rejected.json). Feed each emitted report into the next call. Require `profile → replay → replay` to give exit codes `1 → 1 → 1`, the same input digests, witness, violation set and indices. Recompute decisions and check fresh proof terms on every replay. Do not trust paths from the prior report.
- [x] **C3** On the second replay, vary each input by one byte, then independently alter the packet, interface context, verdict, winning index, violation set or digest. Reject malformed reports, PASS, UNKNOWN and stale inputs with UNKNOWN and exit 2. A replay can never issue an installation grant.

## D · Partition memory

[Diagnostic traversal](../control/diff.go) · [Certificate construction](../control/partition.go) · [Scaling fixtures](scaling.md)

- [x] **D1** Report separate high-water marks for `Compare` and certificate construction. Define the accounting unit and lifetimes. Count simultaneously retained backing storage for cuts, active rule subsets and partial trees, including a lower result held while visiting the upper branch. Count shared storage once. Track retained output and probe storage separately. Document exclusions such as allocator overhead and the external checker.
- [x] **D2** Use the [singleton and crossing-cuts fixtures](../control/analysis_test.go). Check a hand-counted peak, release storage on branch exit and verify the peak across siblings. Cover success, early counterexample, cancellation and exhaustion. Run each path one work unit short of its own successful run. Separately exceed the certificate leaf limit. Require an error with no partial result in each case.
- [x] **D3** Publish raw results and reproduction commands for 128, 256, 512 and 1,024 rules with disjoint and nested intervals. Record fixture digests, toolchain, budget, verdict, work, visited cells or retained leaves, and measured peak bytes. Report allocation totals and process RSS separately if collected. Confirm that enabling measurement preserves decisions, indices, witnesses and exhaustion behavior.

## Completion checks

- [x] **E1** Run `scripts/verify.sh`, `ACL_REQUIRE_HISTORY=1 scripts/verify.sh --go` and `scripts/verify.sh --netns` on the same clean inputs with Python unavailable. Preserve the existing 44 Go tests, seven network scenarios and five negative controls. Require the new regression cases in the full receipt and reject missing, skipped or failed cases.
- [x] **E2** Verify the full manifest, both tagged archives and their external Rattle consumers. Compare packet decisions, errors and indices on shared Go and Rattle fixtures. Refuse approval for unsupported scenarios and exhausted checks.
- [x] **E3** Update the audit with the exact tested commit, measurements, receipt digest and independent review. Separate proved claims, observed kernel behavior and assumptions about the external writer. Leave incomplete items open. Completing this list does not publish a tag or install a firewall.
