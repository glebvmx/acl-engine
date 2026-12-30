# nftables execution model

The `execution/v1` command checks a single packet against an explicit filter program. This is a diagnostic for the [dual-stack model](profile.md). A positive result does not establish universal policy safety or authorize installation.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl execution examples/hooks.json examples/hooks-query.json
```

In the [example](../examples/hooks.json), the operator [expects](../examples/hooks-query.json) a forwarded UDP packet to be accepted. The early inet base accepts it. A later IPv4 base jumps to `inspect`, which goes to `finish`. The return skips the rest of `inspect` and resumes in `late`. Rule 1 there drops the packet. The command returns FAIL (exit 1) with the query, selected path, final verdict, trace and proof references. Use the same snapshot and query to reproduce it. MATCH (0) means the observed verdict matched the expected verdict for this packet. UNKNOWN (2) includes invalid input, exhausted limits or missing proof.

## Compile a dual-stack ACL

Supply a snapshot containing `interfaces` and `acl`. The latter uses the ordered rules of the [dual-stack profile](profile.md). For a query the verifier selects input, forward or output from the interface pair. It builds one inet chain at priority zero with a drop policy. Each source rule becomes one guarded accept or drop. Do not mix `acl` and `chains` in a snapshot.

```sh
.work/acl execution examples/acl-chain.json examples/acl-query.json >.work/acl-trace.json
.work/acl recheck execution examples/acl-chain.json examples/acl-query.json .work/acl-trace.json
```

The [example ACL](../examples/acl-chain.json) and [IPv6 query](../examples/acl-query.json) return MATCH at zero-based rule 2. Rule 0 is IPv4. Rule 1 denies WAN traffic. The packet arrives on LAN. An explicit denial also reports its rule index. A default denial has a null index.

[Execution.antt](../checks/proofs/Execution.antt) proves `first_match` by induction over the source entries. The theorem `compiled_first` carries this result to the decision tree. Event 0 represents implicit deny. Event `i + 1` identifies source position `i`. Each certificate checks the whole generated body against this construction, including branches skipped by the query. [TestProfileLowering](../control/execution_test.go) changes a skipped IPv4 verdict in both proof inputs and requires rejection.

These theorems concern normalized entries, a complete packet and the generated chain. The JSON decoder and correspondence to Linux are tested separately. MATCH answers one query. Use `profile` for a policy change over the whole modeled domain.

## Supported program

Provide `interfaces` as in the dual-stack profile and a `chains` array. Each chain has a globally unique `name`, a `family` of ip, ip6 or inet, and ordered `rules`. Names are 1–31 ASCII alphanumeric characters or underscores and cannot start with a digit. A base additionally specifies a `hook`, signed 32-bit integer `priority` and `policy` of accept or drop. The model uses one global schedule for the supplied filter chains.

| Packet context | Hook order |
| --- | --- |
| Ingress only | prerouting → input |
| Ingress and egress | prerouting → forward → postrouting |
| Egress only | output → postrouting |

Prerouting sees only ingress and postrouting only egress. Within each hook, lower priorities run first. Ties for overlapping families are rejected, including ties between inet and either IP family. Inet applies to both versions. A base accept continues at the next selected base. A drop terminates the whole path. Completion without a drop accepts, including an empty schedule. This differs from the implicit deny at the end of an ACL.

A rule has an `op` and an optional `match`. Use the dual-stack predicate fields without action or direction. A missing predicate matches unconditionally. The operations are accept, drop, continue, return, jump and goto. Only jump and goto take a `target`, which must name a regular chain in the same family. A jump resumes at the following rule on return. A goto inherits its caller's return address. A regular chain falling through returns. Returning from a base selects its policy. The checker validates even unreachable targets and rejects cycles before execution.

Queries specify `iif` and `oif` as name selectors, absent or other. They include both IP addresses, protocol and ports (zero for ICMP), plus `expected` as accept or drop. Use complete, unfragmented headers. The selected path is an input assumption. Connection state, translation, route selection, priorities relative to external kernel modules and arbitrary nft syntax are outside this profile.

## Checked boundary

The binding generator reads the query again and checks its addresses, protocol, ports, path, family and expected verdict against the submitted frame and expectation. It also checks the zone assignment and the absence of fragmentation. [TestExecutionSource](../control/source_binding_test.go) changes both normalized copies while keeping the observed verdict and events fixed. AnTT must reject the changed field even when both copies agree.

[Execution.antt](../checks/proofs/Execution.antt) models finite control flow with explicit continuations. Structural recursion ensures termination. The theorem `preserves` relates decision-tree compilation to interpretation under arbitrary return and accept continuations. The theorem `same_trace` proves the same result for the full schedule, including the ordered sequence of matched rules and base defaults. The generated proof checks strict priority order on the selected path, the full trace and agreement or disagreement with the query. A second module binds the normalized program, packet, event labels, inventory, input hashes and expectation. The [source projection](../control/chain_source.go) separately sorts the base chains and checks the full schedule, including defaults and bodies. It follows both jump and goto edges from every base, even when a packet skips a hook, family or branch. For each source position AnTT checks the condition, outcome and continuation. It compares event labels and interface names with their zones. See the [fifteen mutation tests](../control/chain_source_test.go).

The projection uses the submitted event numbers as identifiers. It requires a one-to-one mapping for all reachable positions. The JSON parser, graph validation and construction of reference terms remain trusted. Unreferenced regular chains receive input validation only. Two empty targets can lower to the same return instruction.

[TestHookVisibility](../control/execution_test.go) checks 12 UDP queries in Go and AnTT. A table independent of the packet generator specifies the expected verdict and ordered trace for every combination of IP family, path and port. [TestHookMatrix](../control/execution_test.go) deletes and duplicates each tuple in turn and requires the coverage check to reject each change.

| Family and path | Destination port 42000 | Destination port 42001 |
| --- | --- | --- |
| IPv4 input | Accept at `local.0` | Drop by input policy |
| IPv6 input | Drop by input policy | Drop by input policy |
| IPv4 and IPv6 output | Return to the `send` accept policy | Return to the `send` accept policy |
| IPv4 forward | Accept at `early.0` and by the late policy | Accept at `early.0`, then drop at `late.1` |
| IPv6 forward | Accept at `early.0`, then drop by `only6` policy | Accept at `early.0`, then drop by `only6` policy |

[TestNetworkModels/execution](../control/topology_test.go) sends the same packets through a router and two endpoints in disposable Linux namespaces. Each tuple counts toward coverage only after the test compares delivery and counters from a separate native ruleset with the Go verdict and trace. Counters establish which instrumented rules fired. AnTT checks trace order. The [negative controls](../control/execution_test.go) cover lost events, substituted expectations and verdicts, ambiguous priority, invalid targets and cycles. Run all checks with `scripts/verify.sh --netns`.

The input caps are 1 MiB per file, 12 named links, 32 chains, 128 rules total and 1,024 expanded rule and chain visits across the bases. The 90-second proof deadline also applies.
