# Scaling the policy checker

[Project](../README.md) · [Verification guide](verification.md) · [Roadmap](../ROADMAP.md)

The EDGE-IN example compares a 128-rule ACL with two 131-rule proposals. Both retain management SSH and add authorized HTTPS and DNS access. The only difference between the proposals is the action at zero-based index 46. The operator includes a guest SSH flow in both the exception and forbidden ACLs so the example tests whether isolation takes precedence.

| Candidate | Rule 47 for TCP port 22 | Checked result |
| --- | --- | --- |
| `approved.json` | Deny | PASS for all normalized packets |
| `rejected.json` | Permit | FAIL with `isolation_violation` from `192.168.50.17` to `10.0.0.5` |

## Reproduce the example

Build the [Go command](go.md#commands) and use the [verification toolchain](verification.md#verify-locally). The fixture generator creates a new directory and refuses to overwrite one. Both commands below use the default budget. The second proof run intentionally exits 1.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
(cd control && ACL_EDGE_DIR=../.work/edge-in go test -count=1 -run '^TestExportEdge$' .)
.work/acl verify .work/edge-in/current.json .work/edge-in/approved.json .work/edge-in/operator.json
.work/acl verify .work/edge-in/current.json .work/edge-in/rejected.json .work/edge-in/operator.json
```

Repeat the two proof runs with `-budget 10000` after `verify`. The approved case becomes UNKNOWN. The rejected case still yields a checked witness. Reusing the accepted certificate with the rejected input fails the [input equality check](../checks/proofs/Input.antt).

## How the verifier spends its budget

- Validate all inputs before trying a witness. Reserve at most one eighth of the work budget for testing lower corners of permitted rules, starting with isolation and management. Each probe costs five units plus the total number of rules. AnTT checks counterexamples against the complete inputs.
- If no probe finds a violation, split the packet domain. For each dimension, consider the median internal boundary. Prefer a split that duplicates the fewest active rules, breaking ties by boundary count and then dimension. Stop considering a suffix after an earlier rule covers the entire box.
- Each visited box costs five units plus the number of active rules entering it. Charge each positive leaf another five units plus the original rule count. Unspent probe units remain available for the traversal. A violation discovered during traversal can end the search without a complete tree.
- The [AnTT proof](../checks/proofs/Coverage.antt) checks first-match decisions and indices independently of split selection. A missed probe or a partially visited tree cannot establish PASS. The counters bound proposed work. They are not a guarantee of wall time or system memory consumption.

## Measurement protocol

```sh
./scripts/verify.sh
(cd control && go test -count=1 -run '^$' -bench '^BenchmarkProofMatrix$' -benchtime=1x .)
```

The [fixture generator](../control/fixtures_test.go) accepts `ACL_EDGE_SIZE` from 46 to 1,024. Set `ACL_EDGE_OVERLAP=1` to generate nested intervals. The [Go proof benchmark](../control/matrix_test.go) checks both shapes, four sizes and both verdicts serially with a budget of 5,000,000 units. It verifies snapshot hashes, saved proof bytes and the rejected witness before accepting a measurement. Times include local checking. The reported Go allocations exclude the external compiler.

## Peak partition storage

The [raw measurements](partition-memory.csv) pair the [diagnostic traversal](../control/diff.go) with [certificate construction](../control/partition.go) for each proposal. Compare rows with identical input hashes. The hashes cover each complete JSON file with its final newline, as written by `TestExportEdge`. The rows include the Go toolchain and platform because slice capacities and element sizes can vary.

Run these commands from the repository root with the recorded Go toolchain.

```sh
mkdir -p .work
(cd control && go test -count=1 -v -run '^TestPartition(Storage|Matrix)$' .) >.work/partition.log &&
  sed -n 's/^.*PARTITION_ROW //p' .work/partition.log >.work/partition-memory.csv &&
  cmp docs/partition-memory.csv .work/partition-memory.csv
```

Each row gives one traversal's charged work under its own budget. The diagnostic path uses up to 10,000,000 units to enumerate all cells. A `no_violation` outcome allows changes within the operator's exceptions. The certificate path uses up to 5,000,000 units and reports retained leaves for a complete tree or a counterexample. These are search outcomes. Only the subsequent AnTT check and input binding can establish a verified result.

| Column | Accounting in bytes |
| --- | --- |
| `peak_bytes` | High-water mark of simultaneously live partition buffers during this traversal |
| `probe_bytes` | Separate maximum key and value payload in the deduplicated corner map before traversal |
| `output_bytes` | Payload retained at return, including owned tree strings or diagnostic decimal strings, shadow slice capacity, witness map entries, address text and index values |

Compute a slice's backing bytes as its capacity times the Go element size. Each selected rule array lives from entry to exit of its recursive call. A shortened prefix shares the same backing array. Diagnostic cut lists live across all children. Certificate cuts live only through pivot selection on one axis. The lower subtree stays live while the upper one is built. Both child strings overlap the new parent string at a join. Completed protocol trees stay live while later protocols run. The string literal `leaf` uses shared static storage. The final trees pass to the caller without another copy, so adding the three columns would double count storage.

The scope excludes temporary prefix search buffers, parsed input, shared constants, arithmetic scratch, stack frames, temporary copies inside slice growth and formatting, map and allocator overhead, garbage awaiting collection and the external checker. Process RSS and cumulative allocation totals describe different lifetimes and are excluded from the CSV.

[Regression tests](../control/storage_test.go) compare results with measurement enabled and disabled, including first-match indices, witnesses and complete tree bytes. The maximum-address singleton keeps five rule buffers and four two-element cut lists live in the diagnostic path. The certificate path keeps five rule buffers at its peak. Four adjacent source quarters test retention of the lower result while visiting its sibling. Both paths must unwind on cancellation and one unit short of the singleton's exact budget. An ICMP violation discovered after completing TCP and UDP discards both earlier trees. Crossing cuts independently exhaust the certificate leaf limit while diagnostic traversal still covers all 2,403 cells.

## Go measurements

One Linux x86-64 run with Go 1.24.4 and a populated Bazel cache produced these elapsed times in seconds. Each pair gives disjoint and overlapping intervals in that order. The certificates for both shapes have the same leaf count.

| Current rules | Approved | Rejected | Positive leaves |
| ---: | ---: | ---: | ---: |
| 128 | 1.54 / 1.52 | 1.53 / 1.52 | 153 |
| 256 | 1.67 / 1.66 | 1.55 / 1.57 | 281 |
| 512 | 2.04 / 2.06 | 1.63 / 1.62 | 537 |
| 1,024 | 3.50 / 3.42 | 1.74 / 1.75 | 1,049 |

The historical results below include process memory samples. Those figures use a different measurement method from the Go allocations above.

## Observed results for v0.7.1

Linux x86-64, Bazel 9.3.1, [pinned Rattle compiler](verification.md#verify-locally), work budget 5,000,000. These measurements describe the fixtures above. More fragmented rules can exhaust the budget at smaller rule counts.

| Current / candidate | Ranges | Checked | Leaves | Seconds | CLI MiB | Rattle MiB | Certificate bytes | Binding bytes |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 / 131 | Disjoint | PASS | 153 | 1.545 | 21.5 | 361.2 | 52314 | 40578 |
| 128 / 131 | Disjoint | FAIL | 0 | 1.518 | 21.4 | 349.5 | 47942 | 41594 |
| 128 / 131 | Nested | PASS | 153 | 1.572 | 21.4 | 355.3 | 52314 | 40578 |
| 128 / 131 | Nested | FAIL | 0 | 1.554 | 21.4 | 344.8 | 47942 | 41594 |
| 256 / 259 | Disjoint | PASS | 281 | 1.711 | 22.6 | 397.9 | 101722 | 79234 |
| 256 / 259 | Disjoint | FAIL | 0 | 1.571 | 22.5 | 352.4 | 92998 | 80250 |
| 256 / 259 | Nested | PASS | 281 | 1.706 | 22.6 | 389.6 | 101722 | 79234 |
| 256 / 259 | Nested | FAIL | 0 | 1.570 | 22.4 | 352.1 | 92998 | 80250 |
| 512 / 515 | Disjoint | PASS | 537 | 2.187 | 24.1 | 511.2 | 200538 | 156546 |
| 512 / 515 | Disjoint | FAIL | 0 | 1.636 | 24.4 | 363.4 | 183110 | 157562 |
| 512 / 515 | Nested | PASS | 537 | 2.190 | 24.2 | 494.3 | 200538 | 156546 |
| 512 / 515 | Nested | FAIL | 0 | 1.626 | 24.2 | 356.9 | 183110 | 157562 |
| 1024 / 1024 | Disjoint | PASS | 1049 | 3.591 | 27.3 | 941.7 | 397642 | 310717 |
| 1024 / 1024 | Disjoint | FAIL | 0 | 1.762 | 27.6 | 382.6 | 362806 | 311733 |
| 1024 / 1024 | Nested | PASS | 1049 | 3.479 | 27.5 | 888.8 | 397642 | 310717 |
| 1024 / 1024 | Nested | FAIL | 0 | 1.786 | 27.6 | 382.6 | 362806 | 311733 |

The 1,024-rule disjoint positive case returned UNKNOWN at the default budget of 1,000,000. The negative case still produced a checked violation. The smaller 128/131 pair produced both expected results at the default budget.
