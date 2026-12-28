# Scaling the policy checker

[Project](../README.md) · [Verification guide](verification.md) · [Roadmap](../ROADMAP.md)

The EDGE-IN example compares a 128-rule ACL with two 131-rule proposals. Both retain management SSH and add authorized HTTPS and DNS access. The only difference between the proposals is the action at zero-based index 46. The operator includes a guest SSH flow in both the exception and forbidden ACLs so the example tests whether isolation takes precedence.

| Candidate | Rule 47 for TCP port 22 | Checked result |
| --- | --- | --- |
| `approved.json` | Deny | PASS for all normalized packets |
| `rejected.json` | Permit | FAIL with `isolation_violation` from `192.168.50.17` to `10.0.0.5` |

## Reproduce the example

Use the [verification toolchain](verification.md#verify-locally). The fixture generator creates a new directory and refuses to overwrite one. Both commands below use the default budget. The second proof run intentionally exits 1.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
python3 -BEs scripts/scale.py .work/edge-in
python3 -BEs scripts/prove.py .work/edge-in/current.json .work/edge-in/approved.json --operator .work/edge-in/operator.json
python3 -BEs scripts/prove.py .work/edge-in/current.json .work/edge-in/rejected.json --operator .work/edge-in/operator.json
```

Repeat the two proof runs with `--budget 10000`. The approved case becomes UNKNOWN. The rejected case still yields a checked witness. Reusing the accepted certificate with the rejected input fails the [input equality check](../checks/proofs/Input.antt).

## How the verifier spends its budget

- Validate all inputs before trying a witness. Reserve at most one eighth of the work budget for testing lower corners of permitted rules, starting with isolation and management. Each probe costs five units plus the total number of rules. AnTT checks counterexamples against the complete inputs.
- If no probe finds a violation, split the packet domain. For each dimension, consider the median internal boundary. Prefer a split that duplicates the fewest active rules, breaking ties by boundary count and then dimension. Stop considering a suffix after an earlier rule covers the entire box.
- Each visited box costs five units plus the number of active rules entering it. Charge each positive leaf another five units plus the original rule count. Unspent probe units remain available for the traversal. A violation discovered during traversal can end the search without a complete tree.
- The [AnTT proof](../checks/proofs/Coverage.antt) checks first-match decisions and indices independently of split selection. A missed probe or a partially visited tree cannot establish PASS. The counters bound proposed work. They are not a guarantee of wall time or system memory consumption.

## Measurement protocol

```sh
./scripts/verify.sh
python3 -BEs scripts/benchmark.py --budget 5000000
```

[The generator](../scripts/scale.py) creates disjoint UDP service ports or nested port intervals in descending order. Every service has a reachable first match. At the 1,024-rule per-ACL cap, the candidate retires the last three services to make room for the three changes. The five operator rules are additional.

[The benchmark](../scripts/benchmark.py) runs each case once, serially, using a populated Bazel cache. Times cover the entire CLI invocation. Memory values are the largest observed Linux `VmHWM` for the Python CLI and any one Rattle process in this workspace's Bazel output base, sampled every 25 ms. They exclude the Bazel server and are neither a sum nor a whole-machine peak. Certificate and binding sizes count the generated AnTT source bytes. FAIL needs no coverage leaves.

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
