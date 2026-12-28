# Verified nftables input profile

The optional [backend](../scripts/backend.py) implements [nft-input-ipv4/v1](../profiles/nft-input-ipv4-v1.json). The [Rattle library](library.md) has no dependency on it.

## Check a snapshot

Use the [pinned toolchain](verification.md#verify-locally) from the repository root. The [running example](../examples/backend-running.json) is a complete numeric JSON listing from an isolated namespace with an empty ACL installed.

```sh
python3 -BEs scripts/backend.py --current examples/current.json \
    --candidate examples/approved.json --operator examples/operator.json \
    --running examples/backend-running.json --generation 1
```

Expect PASS (exit 0). Substitute `examples/candidate.json` for the candidate to get FAIL (1). Set `--budget 1` for UNKNOWN (2). Any other exit or incomplete output also blocks application. The CLI produces an audit report. It has no installation command and accepts no serialized grant.

## Exact profile

The caller must supply the entire output of `nft -nj list ruleset` for an exclusively controlled namespace, plus a trusted positive generation number. Supplying an excerpt cannot establish exclusivity. The permitted configuration has exactly one IPv4 table, one input filter chain at priority zero with a drop policy, an initial visible-fragment drop, ordered TCP, UDP or ICMP rules, and an unmatched-packet counter. Each ACL rule has the comparisons, counter and terminal verdict in the [documented order](linux.md#supported-transaction).

The importer rejects unsupported objects, ambiguous handles, missing fields, duplicate JSON keys, additional expressions, policy drift and mismatches with the current ACL. The verifier assumes a complete IPv4 header at input. Fragmented packets with a visible fragment offset or More Fragments bit hit the initial drop. The AnTT correspondence theorem covers the unfragmented model. Earlier reassembly and raw packet parsing are outside that proof.

Do not use this profile for IPv6, interface matches, multiple hooks, forwarding, stateful expressions, translation, route selection, marks, sets or other tables. The extended research profiles have their own scope. Their results cannot produce this approval.

## From evidence to a single transaction

1. Under exclusive control, snapshot the generation, current ACL, candidate, protected constraints and full running ruleset. Keep a known-good rollback batch. The operator controls the profile and constraints.
2. Call `backend.verify(raw, generation, budget)` with immutable byte strings keyed by `current`, `candidate`, `operator` and `running`. Exceptions represent UNKNOWN. A rejected change has no approval.
3. For PASS, reread all four inputs and the generation while retaining the writer lock. Call `decision.approval.consume(fresh, generation, decision.report)`. This checks the report, inputs, profile, model, compiler, transaction and saved proofs. Only one caller can obtain the batch. An unsuccessful attempt also consumes the approval.
4. The caller owns the atomic submission of that exact batch, readback and recovery. Use `backend.check_readback(batch, listing)` on a fresh complete listing before acknowledging success. If the application outcome is unknown, reconcile it with live state before retrying. A new verification is required after any change or failed attempt.

The generation is an external monotonic fence. The caller supplies authenticated snapshots and must prevent a race between the last read and commit. The digest includes handles and counters, so even a counter increment before consumption invalidates the snapshot. A report is not a signature. The process, operator, compiler and proof workspace must be trusted. The in-memory approval does not provide a distributed lock or defend against code execution in that process. The existing [Go API](linux.md#go-control-plane) retains its original contract and does not consume this profile's grants.

## What is proved

[Backend.antt](../checks/proofs/Backend.antt) lowers normalized comparison blocks to the [hook execution model](execution.md). Structural induction connects each first-match verdict to the input chain. The generated binding checks that the independently decoded running table and proposed batch have the submitted rule sequences. The `compose` theorem then transfers preservation of all three policy invariants to the **executed** old and new programs on every valid IPv4 packet. The JSON decoder, fragment guard interpretation, executable toolchain and Linux kernel remain trusted.

The [test matrix](../scripts/test_backend.py) covers reordering, lossy imports, mutations, budget exhaustion, stale generations, changed kernel state, missing proofs, concurrent consumption, rejected batches, replacement, independent readback and rollback. Run `scripts/verify.sh --netns` to include it and the [larger regression fixtures](scaling.md).

## Measured limits

One warm run on Linux x86-64 with nftables 1.1.3 and Python 3.13.5 gave these wall times for the commands above. These small examples are reproducibility checks, not throughput estimates.

| Case | Seconds | Certificate bytes | Binding bytes |
| --- | ---: | ---: | ---: |
| Empty ACL to one permitted HTTPS rule | 1.735 | 1,330 | 2,299 |
| Unauthorized subnet | 1.583 | — | — |
| Work budget 1 | 0.100 | — | — |

The CLI limits each file to 1 MiB. The table decoder accepts at most 4 MiB, 1,024 ACL rules and the fixed envelope. The combined rule limit is 2,112, the leaf limit is 2,048 and the proof timeout is 90 seconds. The default budget is 1,000,000 units, configurable up to 10,000,000. A limit can be reached before the maximum rule count.
