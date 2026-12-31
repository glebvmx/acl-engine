# Tracked IPv4 forwarding

[Go commands](go.md#extended-models) · [Roadmap](../ROADMAP.md) · [Proof](../checks/proofs/Forwarding.antt)

A filter at FORWARD sees destination translation before it sees source translation. For example, a packet to `192.0.2.1:42001` can reach the filter with destination `198.51.100.2:42000`. Its reply reaches the filter with the server's source address. Source restoration happens later. Testing both decisions against the original destination can hide a lost management reply.

## Run the example

Use the [pinned verifier](verification.md#verify-locally) from the same checkout as the proof sources. The [Engine 0.0.4 release notes](release-v0.0.4.md) describe the original forwarding check. From the repository root run

```sh
set -- examples/tracking-current.json examples/tracking-approved.json examples/tracking-operator.json \
       examples/forward-bindings.json examples/forward-routes.json examples/forward-pin.json
.work/acl forwarding "$@" >.work/forward.json
.work/acl recheck forwarding "$@" .work/forward.json
```

The forwarding command checks four choices and returns PASS. Substitute [tracking-rejected.json](../examples/tracking-rejected.json) for the candidate to get FAIL on choice 0 in `established_reply`. The counterexample identifies the missing management permission. An established connection may survive the change even when new connections are blocked.

In Go use `control.Inspect(ctx, root, "forwarding", paths, control.DefaultBudget)` with the same six paths. Exit 0 means PASS, 1 means a checked violation, and 2 means UNKNOWN. No result authorizes installation.

## What the proof covers

Forwarding uses the same [ordered choice check](translation.md#evidence) as translation. The proof covers each declared return path, including asymmetric paths. Replacing the same target in both normalized copies must also pass the independent comparison with the declared targets.

Use the [tracking policy syntax](tracking.md), [binding inventory](translation.md) and [route snapshot](routing.md). The operator supplies a trusted [pin](../examples/forward-pin.json) containing the route generation and SHA-256 of the exact route and binding files. The caller authenticates the inputs, verifies their freshness and keeps them stable. A matching older snapshot and pin can still pass.

Collect the actual ingress for both directions. Replies default to the reversed interface pair. Use [per-allocation interfaces](translation.md#interfaces-for-each-allocation) to declare an asymmetric `return_path` or different DNAT outputs for a single original tuple. The caller must confirm each ingress. The route lookup independently checks where each leg leaves. An unknown or variable ingress for the same allocation is outside this profile.

| Translation | Original direction at FORWARD | Reply direction at FORWARD |
| --- | --- | --- |
| DNAT | Translated tuple | Reverse of translated tuple |
| SNAT or masquerade | Original tuple | Reverse of original tuple |

The `active_inputs` check requires an active named ingress for the original packet and for the reply of every choice. The [asymmetric reply test](../control/flow_source_test.go) withdraws an interface used only by the second reply in the generated binding. Even a rejected policy must supply a consistent path for every choice.

For each declared choice the verifier requires a unique active route in both directions. Each output must agree with the declared path. The [AnTT model](../checks/proofs/Forwarding.antt) checks route ranking and the two headers. It checks unauthorized expansion, required management and isolation for new and established original packets and established replies. It checks every listed alternative before returning PASS. The report contains the tuples at the filter, both interface pairs (`iif`, `oif`, `reply_iif`, `reply_oif`), both zero-based route indices, the input hashes and proof references.

Go validates the input grammar, inventory, link state and pins. The proof uses the normalized policies, active routes and declared choices. AnTT also reconstructs the [entire ranked table](routing.md#checking-the-selected-path) from the declared rows, including rows unused by either leg. For both legs of each choice, AnTT checks the selected row against its [position before sorting](routing.md#checking-the-selected-path). [TestForwarding](../control/forwarding_test.go) substitutes incorrect route indices for the original and reply legs.

`optimal_legs` also checks both winners against the original normalized table for every choice. [The route tests](../control/route_origin_test.go) combine 32 destination ports on one IPv4 address with 128 routes, reject a missing best match on either leg and check stale evidence after tunnel withdrawal. Changing the generation alone cannot repair an inconsistent declared path.

The [isolated router checks](../control/forwarding_test.go) compare UDP delivery, reverse translation and counters with Linux. `TestSplitForwarding/split0` and `TestSplitForwarding/split1` each start a fresh router. The first DNAT choice leaves on `wan0`, the second on `wan1`. Both replies enter on `wan0` and leave on `lan1`. After the NAT rule is removed and the filter changes, only the second allocation loses its reply.

## Limits

This offline profile covers up to 32 explicit TCP or UDP choices on distinct named ingress and egress interfaces. It uses the default budget and the structural limits of the three input models. Ambiguous route outputs, local delivery, redirect, a mismatch with the pin and missing routes return UNKNOWN. Use the separate routing model for multipath analysis.

[TestMappingBounds/forwarding and TestMappingFlowLimits/forwarding](../control/network_limits_test.go) require AnTT to check 32 paths for one flow and again across four flows. Both cases require management access in both established directions. In the four-flow case, removing reply source port 43031 from the candidate must produce a missing management witness at index 31, entering on `wan0` and leaving on `lan0`. Both layouts reject 33 choices. A separate timeout check requires UNKNOWN and no saved proof even when all paths parsed successfully.

The caller must enumerate every relevant binding, including surviving connections. The model assumes a valid tracked flow and one translation per choice. It does not infer inventory completeness, timeouts, related or invalid packets, multiple NAT stages, arbitrary hook programs, packet delivery or the behavior of a live multi-table installation. The [transaction API](backend.md) remains limited to IPv4 input.
