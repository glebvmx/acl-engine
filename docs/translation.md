# ACLs at a translation boundary

The offline `translation/v1` profile compares [dual-stack ACL format](profile.md) policies on an explicit set of translated **IPv4 TCP and UDP** flows. The mapping inventory is fixed for the comparison. The two observation points are the translated original packet and the restored reply. For source translation these can be downstream of postrouting. Do not treat them as the tuples visible to a forward filter before SNAT.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl translation examples/current.json examples/nat-approved.json examples/nat-operator.json examples/nat-bindings.json
.work/acl translation examples/current.json examples/nat-rejected.json examples/nat-operator.json examples/nat-bindings.json
```

The first candidate denies one forbidden destination after DNAT. The second permits both allocation choices. The second target port, 42001, violates isolation. FAIL includes the zero-based allocation index, rewrite, DNAT status, original and translated endpoints, reverse wire input, restored tuple and the violating ACL decisions. The exit codes are 0 for PASS, 1 for FAIL and 2 for UNKNOWN. No result authorizes installation.

## Binding inventory

The operator supplies [bindings](../examples/nat-bindings.json) with `exhaustive` set to true, an address map and exact original flows. Include all live bindings and every first-packet allocation the allocator may select. Each flow specifies the original transport tuple, ingress and egress names, one rewrite kind and a nonempty array of target address and port pairs. Each pair is a complete permitted allocation. Reply paths exchange the two interfaces.

| Kind | Replaced endpoint | Address |
| --- | --- | --- |
| dnat | Destination | Declared destination |
| redirect | Destination | Ingress interface address, null egress for local delivery |
| snat | Source | Declared source |
| masquerade | Source | Egress interface address |

Both destination transformations set DNAT status. The first confirmed allocation remains fixed for later packets. Replies invert the binding. No double translation, ambiguous reverse tuples, identity translations, automatic address selection, implicit port pools, fragmented traffic, helpers or route changes are supported. Missing mappings, unresolved addresses, mixed operations and invalid inputs yield UNKNOWN. The operator must establish inventory completeness externally. The verifier cannot detect an omitted real flow from a falsely declared complete inventory.

## Evidence

[Translation.antt](../checks/proofs/Translation.antt) proves first-binding stability, the reverse identity and coverage of both directions of every listed choice. The generated modules check each translated and restored tuple, DNAT flag, policies, inventory and input digests. [Negative tests](../control/paths_test.go) remove a choice, corrupt status and substitute the wrong direction. The [kernel test](../control/topology_test.go) checks four rewrites, first-packet counters, repeated datagrams, return addresses and isolation after translation. Each DNAT port is forced in its own disposable namespace.

The isolated test also flushes the translation rules after a confirmed DNAT exchange and checks delivery in both directions on the retained binding. This models an existing session, without predicting allocation for a new tuple.

The size limits are 1 MiB per file, 256 total ACL rules, 12 interfaces, 128 allocations and 90 seconds for proof checking. Parsing, projection and the supplied mapping remain trusted. Coverage is limited to these declared flows and allocations.
