# Policy changes with connection tracking

The offline `tracking/v1` check proves the [dual-stack policy invariants](profile.md) across a complete set of connection observations. It assumes a filter after connection tracking. Each view uses its own ordered ACLs and the same interface inventory. A PASS covers arbitrary new and existing flows within these assumptions. It supplies no permission to apply an nftables batch.

Build the [Go command](go.md#commands) once and set `RATTLE_ROOT` as described in the [verification guide](verification.md#verify-locally).

```sh
.work/acl tracking examples/tracking-current.json examples/tracking-approved.json examples/tracking-operator.json
.work/acl tracking examples/tracking-current.json examples/tracking-rejected.json examples/tracking-operator.json
```

The first candidate stops accepting new sessions. The second also blocks the required reply to a previously established flow. Expect PASS (0) then FAIL (1) with `view` set to `established_reply`. Use the same three documents to reproduce the result. Treat UNKNOWN (2) as a refusal.

## Complete input

Each of current, candidate, exceptions, management and forbidden contains exactly the six keys below. Each value is an array of [rules](profile.md#inputs-and-meaning). An empty array means implicit deny. Addresses, ports and interfaces describe the packet at the filter in its observed direction. The operator specifies which existing flows must remain permitted, including any required replies.

| Key | Observation |
| --- | --- |
| new | First packet of a flow or original traffic before a reply |
| established_original | Traffic in the original direction after a reply |
| established_reply | Reverse traffic for a tracked flow, including the first reply |
| related_original | An associated error in the original direction |
| related_reply | An associated error in the reply direction |
| invalid | No usable connection direction |

The [operator document](../examples/tracking-operator.json) must declare the exact assumptions. Include existing entries, allow expiry, exclude untracked and offloaded traffic, disable helpers and limit related events to associated ICMP errors. These assumptions are external obligations. The checker conservatively tests every supported header within each observation, even if some combinations may never occur. It does not infer direction from addresses. Missing observations or assumptions, unsupported features and incomplete certificates yield UNKNOWN.

## What the proof covers

[Tracking.antt](../checks/proofs/Tracking.antt) defines a finite UDP observation model. A first packet can create a pending entry. Original packets remain new until a reverse event. After that event, both directions are established. A reverse packet without an entry is new. Expiry can remove an entry between packets. Related errors and invalid packets do not create new data flows in this abstraction.

The theorem `cover` requires one complete preservation proof per observation. The theorem `across_change` covers the next observation for any prior phase, event, decision and expiry choice. This permits arbitrary pre-existing entries. It avoids an assumption that an ACL replacement empties the table. The checker binds every normalized ACL, the inventory and all three input hashes. It checks the full snapshot even when one observation suffices for a counterexample.

[TestTrackingRefutations](../control/network_limits_test.go) builds a separate AnTT counterexample for each of the six views. Removing an established direction breaks required management access. The other cases add an unauthorized permit, using ICMP for related errors. Each subtest calls `Recheck` in tracking mode to reproduce FAIL and requires rejection after changing only the saved state or direction.

The model trusts classification by the tracking subsystem. It does not implement TCP sequence checks, helper expectations, NAT or packet reassembly. [TestNetworkModels/tracking](../control/topology_test.go) compares received packets and state/direction counters across two atomic filter replacements in one isolated router namespace. It covers unsolicited reverse traffic, new traffic, the first reply, subsequent traffic in both directions and a deliberately broken replacement. A UDP datagram to a closed port also triggers a real ICMP destination-unreachable reply. The router must count and deny it as RELATED in the reply direction. **Only the model covers `related_original` and `invalid`.**

The checker accepts up to 256 rules total, 12 named interfaces and 1 MiB per input. It divides the work budget equally among the six views, with at most 2,048 leaves per view and one 90-second proof deadline. The default budget is 1,000,000 and the maximum is 10,000,000.
