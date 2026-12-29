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

| Key | Observation | AnTT counterexample | Isolated Linux observation |
| --- | --- | --- | --- |
| `new` | First packet of a flow or original traffic before a reply | Unauthorized permit | New UDP tuple, including unsolicited reverse traffic |
| `established_original` | Traffic in the original direction after a reply | Missing management access | Original datagram after a reply |
| `established_reply` | Reverse traffic for a tracked flow, including the first reply | Missing management access | First reply and replies across policy changes |
| `related_original` | An associated error in the original direction | Unauthorized ICMP permit | Model only |
| `related_reply` | An associated error in the reply direction | Unauthorized ICMP permit | ICMP destination-unreachable drop counter |
| `invalid` | No usable connection direction | Unauthorized permit | Model only |

The [operator document](../examples/tracking-operator.json) must declare the exact assumptions. Include existing entries, allow expiry, exclude untracked and offloaded traffic, disable helpers and limit related events to associated ICMP errors. These assumptions are external obligations. The checker conservatively tests every supported header within each observation, even if some combinations may never occur. It does not infer direction from addresses. Missing observations or assumptions, unsupported features and incomplete certificates yield UNKNOWN.

## What the proof covers

[Tracking.antt](../checks/proofs/Tracking.antt) defines a finite UDP observation model. A first packet can create a pending entry. Original packets remain new until a reverse event. After that event, both directions are established. A reverse packet without an entry is new. Expiry can remove an entry between packets. Related errors and invalid packets do not create new data flows in this abstraction.

The theorem `cover` requires one complete preservation proof per observation. The theorem `across_change` covers the next observation for any prior phase, event, decision and expiry choice. This permits arbitrary pre-existing entries. It avoids an assumption that an ACL replacement empties the table. The checker binds every normalized ACL, the inventory and all three input hashes. It checks the full snapshot even when one observation suffices for a counterexample.

[TestTrackingRefutations](../control/network_limits_test.go) builds a separate AnTT counterexample for each of the six views. Removing an established direction breaks required management access. The other cases add an unauthorized permit, using ICMP for related errors. Each subtest calls `Recheck` in tracking mode to reproduce FAIL and requires rejection after changing only the saved state or direction.

The model trusts classification by the tracking subsystem. It does not implement TCP sequence checks, helper expectations, NAT or packet reassembly.

[TestNetworkModels/tracking](../control/topology_test.go) checks the four Linux observations above and their order in one isolated router namespace. After establishing a UDP flow on port 42000, the test replaces the filter three times. The approved policy preserves both directions, the broken policy drops replies, and restoring the approved policy permits replies again. A new tuple on port 42001 must stay blocked under all three replacements. The test compares UDP delivery with direction-specific counter changes. For a UDP datagram sent to a closed port under the initial policy, a dedicated counter must record the router dropping an ICMP destination-unreachable reply as RELATED.

[TestNetworkModels/tracking-tcp](../control/tracking_tcp_test.go) keeps a TCP connection open across replacement and rollback in a disposable namespace. The peers exchange data in both directions at each step. A new connection must time out under the replacement policy and succeed after rollback. The test checks the packet counters for each direction and the rule that rejected the new handshake. AnTT checks policy obligations per supplied observation. Linux supplies the connection state.

The checker accepts up to 256 rules total, 12 named interfaces and 1 MiB per input. It divides the work budget equally among the six views, with at most 2,048 leaves per view and one 90-second proof deadline. The default budget is 1,000,000 and the maximum is 10,000,000.
