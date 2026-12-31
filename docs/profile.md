# Dual-stack policy verification

The offline `dual-stack/v1` profile checks the [packet domain](verification.md#dual-stack-reference-domain) for every input, forward and output interface pair. A PASS covers the supplied policy at that boundary. It cannot authorize a Linux transaction. The transaction adapter remains IPv4-only. [Core 0.0.3](library.md#mixed-policies) classifies mixed policies without interface guards. [Engine 0.0.19](roadmap-v0.0.19.md) plans to measure all affected headers by family and interface pair.

## Try the two candidates

One packet can violate both isolation and the restriction on new access. For each reported counterexample AnTT checks the full audit record, including the false flags for obligations that hold. The [replay test](../control/audit_flags_test.go) removes one of two simultaneous reasons and requires rejection.

Run from the repository root with the [pinned toolchain](verification.md#verify-locally). The rejected candidate opens the same UDP service on WAN as on LAN. Although the exception set covers WAN, the isolation invariant still blocks it.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl profile examples/current.json examples/profile-approved.json examples/profile-operator.json
.work/acl profile examples/current.json examples/profile-rejected.json examples/profile-operator.json > .work/wan.json || test "$?" = 1
.work/acl replay examples/current.json examples/profile-rejected.json examples/profile-operator.json .work/wan.json > .work/again.json || test "$?" = 1
.work/acl replay examples/current.json examples/profile-rejected.json examples/profile-operator.json .work/again.json || test "$?" = 1
```

The exit codes are 0 for PASS, 1 for FAIL and 2 for UNKNOWN. Only the first is a positive result. A FAIL contains one checked packet and all violations on that packet, including both decisions and zero-based rule indices. An implicit deny has a null index. Replay requires the same bytes in all three inputs, recomputes both decisions and operator predicates and builds fresh evidence. It ignores previously reported proof paths.

Each replay emits the same three policy digests in `input_sha256`. Use its output as the report for the next replay. An extra digest, including `report` in older replay outputs, is rejected. Restart those chains from the original FAIL or rerun `profile` on the original three files. A prior path never selects the proof to check.

Use `recheck profile` to compare either a PASS or a FAIL. `replay` accepts only a FAIL and requires `spec_sha256` for the shared core specification. Replay uses the same deterministic traversal and budget as the profile. It rejects a different valid witness for the same inputs, as well as a missing or changed model digest. A smaller replay budget can yield UNKNOWN even for an authentic report. Rerun the original profile if the model has changed.

## Inspect a winning rule

Pass the same interface dictionary and one rule array to [execution](execution.md#compile-a-dual-stack-acl) to obtain a trace for a specific packet. The generated chain retains the rule positions across direction, family and interface mismatches. The [example](../examples/acl-chain.json) uses the candidate from the successful profile check above.

## Inputs and meaning

Current and candidate are ordered rule arrays. The [operator document](../examples/profile-operator.json) supplies an interface-to-zone dictionary and three ordered arrays. The first matching action wins in each array, with implicit deny. A new permit must be covered by `exceptions`. Every permit in `management` must survive and every permit in `forbidden` must be denied. Conflicting constraints cannot pass.

Each rule specifies `src` and `dst` CIDRs of one family, `action` (permit or deny) and `protocol` (tcp, udp, icmp for IPv4 or icmpv6 for IPv6). Host bits are masked. TCP and UDP require inclusive `sport` and `dport` intervals. ICMP cannot specify ports. Unsupported fields, unresolved names and impossible contexts fail validation, including in shadowed rules.

| Optional field | Values |
| --- | --- |
| `direction` | `any` by default. Input has only ingress, output only egress, forward has both. Use lowercase `input`, `output` or `forward`. |
| `iif`, `oif` | `*` by default, including absence. `absent` means no interface on that side. `other` means present and outside the dictionary. |
| Named selector on either side | `name:lan0` or `zone:LAN`. Prefixing either with `!` requires a present interface and includes the residual class. |

Names and zones are case-sensitive ASCII strings of 1–15 letters, digits, underscores, hyphens or dots, with no leading dot. The operator supplies the complete dictionary for named matches. Unknown packet interfaces have no named zone. On a change of membership or name, verify again. This profile considers all possible interface pairs without assuming route reachability, NAT, connection state or other chains. Fragmented or incomplete packets are excluded.

## Evidence and limits

[Interfaces.antt](../checks/proofs/Interfaces.antt) projects arbitrary interface identifiers into absent, residual and one slot for each sorted name. Projection is bounded and idempotent and preserves direction. [Profile.antt](../checks/proofs/Profile.antt) checks a dependent table with every pair of slots, both families and all three protocols per family. Each cut partitions a closed box. A leaf has to establish uniform first-match decisions on the original lists for all five predicates. The theorem `ipv4_order` relates unconstrained IPv4 rules to the original specification. A counterexample proves the negation of preservation.

Both generated AnTT modules include the SHA-256 digests of the exact current, candidate and operator files. The binding checks their equality at `bound_hashes` along with the normalized policy, name and zone dictionaries and any reported witness. [TestProfileDigests](../control/models_test.go) adds whitespace to each file in turn for both PASS and FAIL. AnTT must accept all six regenerated pairs and reject all twelve combinations of old and new modules at `bound_hashes`. A compiler startup failure cannot satisfy this check.

The binding also reads `operator.interfaces` separately from the inventory constructor. AnTT checks sorted interface names, distinct sorted zone names and the zone ID for each interface. Tracking and forwarding share the name tables and check the numeric assignment in all six views. [Inventory tests](../control/state_source_test.go) change both normalized copies while preserving the decision and the original input hashes.

For each of the five rule lists, Go projects the direction and both interface selectors again from the validated rows. AnTT checks the entire ordered list of guards, including skipped rules. Tracking and forwarding include all six views. Execution checks this property for `snapshot.acl`. Explicit chains use a separate [schedule and branch check](execution.md#checked-boundary). See the [guard tests](../control/guard_source_test.go).

The same lists have a second projection for packet predicates. Go derives the family, masked addresses, prefix lengths, protocol, inclusive port endpoints and action directly from validated rows. AnTT checks the ordered projection against the submitted predicates. [Mutation tests](../control/predicate_source_test.go) change the same field in both generated modules while preserving the observed outcome. Parsing and building the reference list still depend on Go.

[TestProfileZoneChange](../control/models_test.go) pins the IPv6 permit to `lan0` while management requires access from the LAN zone. Swapping the two zone assignments changes PASS to FAIL. The witness is an IPv6 input packet on `wan0` to UDP port 42000.

Go remains trusted for hashing, JSON parsing, normalization and name interning. The toolchain and supplied inventory are also trusted. The [namespace fixture](../control/topology_test.go) compares UDP delivery and per-rule counters on a renamed loopback link to the model for both families and both candidates. Source ports immediately below and above 43000 must miss on each link. This tests the examples only.

The checker accepts at most 12 named interfaces, 256 total rules and 1 MiB per document. It bounds positive proofs at 2,048 leaves and AnTT at 90 seconds. The default work budget is 1,000,000, configurable with `--budget` from 1 to 10,000,000. Exhaustion, incomplete checks and invalid inputs yield UNKNOWN.
