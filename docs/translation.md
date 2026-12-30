# ACLs at a translation boundary

The offline `translation/v1` profile compares [dual-stack ACL format](profile.md) policies on an explicit set of translated **IPv4 TCP and UDP** flows. The mapping inventory is fixed for the comparison. The two observation points are the translated original packet and the restored reply. For source translation these can be downstream of postrouting. Do not treat them as the tuples visible to a forward filter before SNAT.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl translation examples/current.json examples/nat-approved.json examples/nat-operator.json examples/nat-bindings.json
.work/acl translation examples/current.json examples/nat-rejected.json examples/nat-operator.json examples/nat-bindings.json
```

The first candidate denies one forbidden destination after DNAT. The second permits both allocation choices. The second target port, 42001, violates isolation. FAIL includes the zero-based allocation index, rewrite, DNAT status, original and translated endpoints, reverse wire input, restored tuple and the violating ACL decisions. The exit codes are 0 for PASS, 1 for FAIL and 2 for UNKNOWN. No result authorizes installation.

## Binding inventory

The operator supplies [bindings](../examples/nat-bindings.json) with `exhaustive` set to true, an address map and exact original flows. Include all live bindings and every first-packet allocation the allocator may select. Each flow specifies the original transport tuple, ingress, egress, one rewrite kind and a nonempty array of targets. Each target declares one permitted allocation.

| Kind | Replaced endpoint | Address |
| --- | --- | --- |
| dnat | Destination | Declared destination |
| redirect | Destination | Ingress interface address, null egress for local delivery |
| snat | Source | Declared source |
| masquerade | Source | Egress interface address |

### Interfaces for each allocation

By default all targets use the flow's named `oif`. For DNAT to different networks set the flow's `oif` to `null` and give **every** target an `oif`. Mixing the two forms gives UNKNOWN.

By default replies enter on the selected output and leave on the original input. For an asymmetric path supply a complete `return_path` on the target, with two interface names from the operator inventory. Redirect uses local delivery and rejects this override.

For example, a DNAT flow entering on `lan0` with `"oif": null` can use this `targets` array. The second server receives traffic on the path through `wan1`. Its replies enter on `wan0` and leave on `lan1`.

```json
[
  {"address": "198.51.100.2", "port": 42000, "oif": "wan0"},
  {"address": "203.0.113.2", "port": 42001, "oif": "wan1",
   "return_path": {"iif": "wan0", "oif": "lan1"}}
]
```

Each allocation has a single declared return path. The translation check trusts these paths. Use [tracked forwarding](forwarding.md) to check each output against a route snapshot.

Both destination transformations set DNAT status. The first confirmed allocation remains fixed for later packets. Replies invert the binding. No double translation, ambiguous reverse tuples, identity translations, automatic address selection, implicit port pools, fragmented traffic, helpers or route changes are supported. Missing mappings, unresolved addresses, mixed operations and invalid inputs yield UNKNOWN. The operator must establish inventory completeness externally. The verifier cannot detect an omitted real flow from a falsely declared complete inventory.

## Evidence

The Go binding generator reads the original flow and target arrays a second time. It emits a literal list in source order, including the rewrite kind, original packet, both interface pairs and target address and port. AnTT compares the entire normalized choice list with this second projection. The [binding tests](../control/choice_binding_test.go) change both generated lists together. The JSON decoder and the claim that the supplied inventory is exhaustive remain trusted inputs.

[Translation.antt](../checks/proofs/Translation.antt) proves first-binding stability, the reverse identity and coverage of both directions of every listed choice. The generated modules check each translated and restored tuple, DNAT flag, policies, inventory and input digests. [Negative tests](../control/paths_test.go) remove a choice, corrupt status and substitute the wrong direction. The [kernel test](../control/topology_test.go) checks four rewrites, first-packet counters, repeated datagrams, return addresses and isolation after translation. Each DNAT port is forced in its own disposable namespace.

The isolated test also flushes the translation rules after a confirmed DNAT exchange and checks delivery in both directions on the retained binding. This models an existing session, without predicting allocation for a new tuple.

[TestNATReplyFilter](../control/paths_test.go) uses a candidate that permits the translated request and denies the restored reply. Removing only the deny must yield an isolation violation on the reply from `192.0.2.1:42001` to `192.0.2.2:42000`. In a separate namespace, [TestNetworkModels/dnat-reply](../control/topology_test.go) checks delivery to `198.51.100.2:42000` and the absence of a reply at the client. Directional counters at FORWARD check the request and return interfaces. A drop counter at postrouting priority 110 matches the restored source address and port after inverse DNAT.

[TestReverseTupleCollision](../control/network_limits_test.go) checks both input orders when one original tuple equals the reverse of another flow's translated tuple. The parser rejects the collision and accepts the same pair with a distinct source port.

[TestMappingBounds/translation and TestMappingFlowLimits/translation](../control/network_limits_test.go) require AnTT to check 128 choices for one flow and again across four flows. Allowing the forbidden destination on the final choice must produce a forward isolation witness at index 127, with original destination port 42004 and translated port 42001. Both layouts reject 129 choices. A separate test stalls the proof worker after generation and requires UNKNOWN with no saved proof. The input limit gives no guarantee that a proof will finish in time.

The size limits are 1 MiB per file, 256 total ACL rules, 12 interfaces, 128 allocations and 90 seconds for proof checking. Parsing, projection and the supplied mapping remain trusted. Coverage is limited to these declared flows and allocations.
