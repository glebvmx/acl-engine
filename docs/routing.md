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

## Checking the selected path

For both routing and [tracked forwarding](forwarding.md#what-the-proof-covers), the binding reads the original next hops and link states again. AnTT filters the declared next hops to active outputs in source order and compares every row, including unused routes. Local delivery uses output zero. A route with all links down has no active outputs. [TestRouteOutputs](../control/source_binding_test.go) removes an active tunnel and reorders the outputs of an unused route.

A separate projection reads the validated query again. AnTT compares the interface ID, family, addresses, protocol and both ports with the normalized ingress, and checks the unfragmented header. The ingress must occur among the named active links. Local output zero cannot serve as an input. The [query tests](../control/flow_source_test.go) cover successful routing and a rejected IPv6 flow.

[Routing.antt](../checks/proofs/Routing.antt) checks the winning route against every eligible alternative. PASS requires preservation on every active output. For FAIL the witness context must use the reported `violating_output`. The proof checks that this output occurs in `lookup` and that the packet violates policy there. [TestRouteWitness](../control/paths_test.go) replaces the only selected tunnel with another unsafe tunnel in both modules. The proof must reject that substitution.

The second module binds the normalized table, packet, inventory, policies and input hashes. Go reads the documents again and retains the rows in source order. AnTT checks that `picked` on the ranked table equals the row at the reported zero-based index in the original order, including its source index, prefix, metric and active outputs. [TestRouteOrigin](../control/paths_test.go) swaps two routes with the same output and different metrics and checks that a stale index fails.

`ranked_complete` compares the entire ranked list with the result of stable insertion in AnTT. It orders the independently projected rows by decreasing prefix length, then increasing metric. Ties retain source order. The check includes unused and withdrawn rows with their active outputs. The [negative tests](../control/ranked_source_test.go) modify both copies of the ranked table while keeping the selected rows and original inputs fixed. The same check applies to [forwarding](forwarding.md).

`source_best` independently compares that row with every other eligible row of the original normalized list, skipping just the selected position. [TestRouteOmission](../control/route_origin_test.go) removes the best route from both ranked copies and substitutes a real row with the same output. The source list stays fixed. Both the IPv4 and IPv6 proofs must fail. Parsing and normalization of raw input remain in Go.

Route collection, parsing, hashing and projection of link availability remain trusted. [TestRouteSelection and TestRouteValidation](../control/paths_test.go) cover local delivery, IPv6, stale generations, missing paths, ties and a forbidden multipath alternative. The [isolated IPv4 router fixture](../control/topology_test.go) checks a local route and compares kernel forwarding lookups as two IPIP links are withdrawn.

## IPv6 fallback and multipath

[TestIPv6RoutePolicy](../control/paths_test.go) adds an IPv6 UDP permit with a matching exception and forbids WAN egress. It checks the selected row in the original table, its metric and all active outputs.

| Active routes | Selected row and metric | Required result |
| --- | --- | --- |
| Tunnel and default | Row 1, metric 5 | PASS through `tun1`. Removing the exception must yield FAIL for unauthorized access. |
| Default only | Row 0, metric 1 | FAIL on `wan0` after withdrawal of row 1 |
| Tunnel and WAN in one multipath row | Row 1, metric 5 | FAIL on `wan0`. Substituting `tun1` in the witness must fail proof checking. |

Changing the generation in the query must invalidate each case. [TestNetworkModels/routing6](../control/topology_test.go) compares the primary and fallback devices with `ip -6 route get` in a fresh router namespace. A veth stands in for the tunnel device. This checks output selection only. The multipath case is model-only.

Coverage is per submitted packet and pinned table. The profile excludes policy routing, marks, multiple tables, encapsulated traffic semantics, NAT and implicit route resolution. Tunnel link selection does not establish reachability at the remote endpoint. The limits are 12 interfaces, 256 total ACL rules, 1 MiB per input and a 90-second proof deadline.
