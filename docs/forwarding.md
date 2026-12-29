# Tracked IPv4 forwarding

[Go commands](go.md#extended-models) · [Roadmap](../ROADMAP.md) · [Proof](../checks/proofs/Forwarding.antt)

A filter at FORWARD sees destination translation before it sees source translation. For example, a packet to `192.0.2.1:42001` can reach the filter with destination `198.51.100.2:42000`. Its reply reaches the filter with the server's source address. Source restoration happens later. Testing both decisions against the original destination can hide a lost management reply.

## Run the example

Use the development checkout and the [pinned verifier](verification.md#verify-locally). From the repository root run

```sh
set -- examples/tracking-current.json examples/tracking-approved.json examples/tracking-operator.json \
       examples/forward-bindings.json examples/forward-routes.json examples/forward-pin.json
.work/acl forwarding "$@" >.work/forward.json
.work/acl recheck forwarding "$@" .work/forward.json
```

The first command checks four choices and returns PASS. Substitute [tracking-rejected.json](../examples/tracking-rejected.json) for the candidate to get FAIL on choice 0 in `established_reply`. The counterexample identifies the missing management permission. An established connection may survive the change even when new connections are blocked.

In Go use `control.Inspect(ctx, root, "forwarding", paths, control.DefaultBudget)` with the same six paths. Exit 0 means PASS, 1 means a checked violation, and 2 means UNKNOWN. No result authorizes installation.

## What the proof covers

Use the [tracking policy syntax](tracking.md), [binding inventory](translation.md) and [route snapshot](routing.md). The operator supplies a trusted [pin](../examples/forward-pin.json) containing the route generation and SHA-256 of the exact route and binding files. The caller authenticates the inputs, verifies their freshness and keeps them stable. A matching older snapshot and pin can still pass.

Before collecting the inventory, confirm that replies enter on the original egress interface. The verifier assumes this symmetry when it constructs the reply. The route lookup checks where the reply leaves. An asymmetric or uncertain return ingress is outside this profile. All targets of a single original tuple must share one output interface. A target routed to a different interface gives UNKNOWN.

| Translation | Original direction at FORWARD | Reply direction at FORWARD |
| --- | --- | --- |
| DNAT | Translated tuple | Reverse of translated tuple |
| SNAT or masquerade | Original tuple | Reverse of original tuple |

For each declared choice the verifier requires a unique active route in both directions. Each output must agree with the declared path. The [AnTT model](../checks/proofs/Forwarding.antt) checks route ranking and the two headers. It checks unauthorized expansion, required management and isolation for new and established original packets and established replies. It checks every listed alternative before returning PASS. The report contains the tuples at the filter, both zero-based route indices, the input hashes and proof references.

Go validates the input grammar, inventory, link state and pins. The proof uses the normalized policies, active routes and declared choices. The [tests](../control/forwarding_test.go) compare delivery, reverse translation and counters with Linux in disposable namespaces, including an established UDP flow after NAT rule removal.

## Limits

This offline profile covers up to 32 explicit TCP or UDP choices on distinct named ingress and egress interfaces. It uses the default budget and the structural limits of the three input models. Ambiguous route outputs, local delivery, redirect, a mismatch with the pin and missing routes return UNKNOWN. Use the separate routing model for multipath analysis.

The caller must enumerate every relevant binding, including surviving connections. The model assumes a valid tracked flow and one translation per choice. It does not infer inventory completeness, timeouts, related or invalid packets, multiple NAT stages, arbitrary hook programs, packet delivery or the behavior of a live multi-table installation. The [transaction API](backend.md) remains limited to IPv4 input.
