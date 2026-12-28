# Route-aware isolation

The offline `routing/v1` profile checks all possible outputs for one ingress packet at a specified route generation. It applies the [dual-stack policy invariants](profile.md) after route selection. It does not authorize a transaction.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
for path in primary backup fallback; do
    .work/acl routing examples/current.json examples/route-candidate.json \
        examples/route-operator.json "examples/route-$path.json" \
        "examples/query-$path.json" || test "$?" = 1
done
```

The primary and backup paths pass. Losing both tunnels selects the default WAN route. The same ACL now violates isolation. FAIL includes the header, rule decisions, zero-based route index, selected prefix and metric, unavailable route indices, alternatives and violating interface. Reproduce with the same five documents. PASS exits 0, FAIL exits 1 and UNKNOWN exits 2.

## Evidence required

- The [route snapshot](../examples/route-primary.json) declares completeness, a positive generation, every named link with a kind (lan, wan or tunnel) and a Boolean availability indicator, and at most 128 routes. A down link means all its next hops have been withdrawn.
- The operator [query](../examples/query-primary.json) must independently pin the generation and SHA-256 of the exact route file. It names a known active ingress interface and a complete IPv4 or IPv6 packet with ports (zero for control packets). The verifier selects the output.
- The [operator policy](../examples/route-operator.json) assigns interfaces to zones and defines exceptions, required management and forbidden traffic. The caller owns the authority and freshness of both snapshots. A stale pin, incomplete link set or missing usable route returns UNKNOWN.

Use a canonical destination CIDR and unsigned 32-bit metric. A local route has a host prefix, zero metric and `via` set to `local`. It selects the input path with no egress. Other routes list one or more distinct named outputs. The longest available matching prefix wins, then the lowest metric. Separate equal-rank routes are ambiguous and rejected. A single explicit multipath list requires every available output to satisfy the policy.

[Routing.antt](../checks/proofs/Routing.antt) checks the selected route against all eligible alternatives and requires a preservation proof per active output. The second module binds the normalized forwarding table, packet, inventory, policies and input hashes. Parsing, projection of link availability and route collection remain trusted. The [tests](../control/paths_test.go) cover local delivery, IPv6, stale generations, missing paths, ties and a forbidden multipath alternative. The [isolated router fixture](../control/topology_test.go) compares local delivery and kernel forwarding lookups as two IPIP links are withdrawn.

Coverage is per submitted packet and pinned table. The profile excludes policy routing, marks, multiple tables, encapsulated traffic semantics, NAT and implicit route resolution. Tunnel link selection does not establish reachability at the remote endpoint. The limits are 12 interfaces, 256 total ACL rules, 1 MiB per input and a 90-second proof deadline.
