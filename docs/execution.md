# nftables execution model

The `execution/v1` command checks a single packet against an explicit filter program. This is a diagnostic for the [dual-stack model](profile.md). A positive result does not establish universal policy safety or authorize installation.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl execution examples/hooks.json examples/hooks-query.json
```

In the [example](../examples/hooks.json), the operator [expects](../examples/hooks-query.json) a forwarded UDP packet to be accepted. The early inet base accepts it. A later IPv4 base jumps to `inspect`, which goes to `finish`. The return skips the rest of `inspect` and resumes in `late`. Rule 1 there drops the packet. The command returns FAIL (exit 1) with the query, selected path, final verdict, trace and proof references. Use the same snapshot and query to reproduce it. MATCH (0) means the observed verdict matched the expected verdict for this packet. UNKNOWN (2) includes invalid input, exhausted limits or missing proof.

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

[Execution.antt](../checks/proofs/Execution.antt) models finite control flow with explicit continuations. Structural recursion ensures termination. The theorem `preserves` relates decision-tree compilation to interpretation under arbitrary return and accept continuations. The theorem `same_trace` proves the same result for the full schedule, including the ordered sequence of matched rules and base defaults. The generated proof checks strict priority order on the selected path, the full trace and agreement or disagreement with the query. A second module binds the normalized program, packet, event labels, inventory, input hashes and expectation. The JSON front end, acyclic graph expansion and attribution of event numbers to source rules remain trusted.

The [kernel comparison](../control/topology_test.go) creates a router and two endpoints in disposable Linux namespaces. It compares local input and output and forwarded UDP delivery and rule counters with an independent native ruleset. Counters establish which rules fired. Trace order is checked in AnTT. The [negative controls](../control/execution_test.go) cover lost events, substituted expectations and verdicts, ambiguous priority, invalid targets and cycles. Run all checks with `scripts/verify.sh --netns`.

The input caps are 1 MiB per file, 12 named links, 32 chains, 128 rules total and 1,024 expanded rule and chain visits across the bases. The 90-second proof deadline also applies.
