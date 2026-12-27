# rattle_net_acl

An experimental stateless IPv4 access control library in Rattle. Rattle classifies individual packets. AnTT checks certificates for policy changes across all normalized TCP, UDP and ICMP packets. Each certificate either establishes the three invariants over the whole domain or identifies a concrete violation.

## Example

An operator permits new TCP access from `198.51.100.0/24` to `192.0.2.10:443`. The candidate opens `192.0.2.0/24` on port 443. The current ACL is empty.

| Destination | Current | Candidate | Authorized exception | Audit result |
| --- | --- | --- | --- | --- |
| 192.0.2.10:443 | Implicit deny | Permit, rule 0 | Yes | No violation for this packet |
| 192.0.2.11:443 | Implicit deny | Permit, rule 0 | No | Unauthorized expansion |

Both examples use source `198.51.100.1:4096`. See the executable [change checks](checks/src/main.rt).

## Check a change with AnTT

Run these commands at the project root after setting up the [local toolchain](#verify-locally).

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
python3 -BEs scripts/prove.py examples/current.json examples/approved.json --operator examples/operator.json
python3 -BEs scripts/prove.py examples/current.json examples/candidate.json --operator examples/operator.json
```

| Exit | Result | Meaning |
| --- | --- | --- |
| 0 | PASS | AnTT checked the preservation theorem for the five normalized ACLs. |
| 1 | FAIL | AnTT checked a specific violation, the old and new decisions and both rule indices. |
| 2 | UNKNOWN | Input, budget, lock, toolchain or proof checking prevented a result. |

The first command proves the permitted change to a single host. The second intentionally exits 1. Its witness uses source `198.51.100.0:0` and destination `192.0.2.0:443`. Port zero and subnet base addresses are valid header values in this model. Every other process exit or missing report is inconclusive. No command commits a configuration.

The report contains the SHA-256 of each input as read, the hash of the coverage proof source and a local path to a generated AnTT file. Compare its explicit policy values with the intended rules. The [positive example](checks/proofs/Certificate.antt) and [counterexample](checks/proofs/Counterexample.antt) are part of the regular proof build. The test suite checks them against the JSON files.

The checker uses the same work budget as the offline analyzer. The prototype limits generated proofs to 64 rules in total, 256 leaves per positive certificate across the three protocols and a 90-second check. The command takes the shared verification lock. The verifier returns UNKNOWN if a proof fails to check, even when the analyzer proposed PASS.

## What the proof covers

[Coverage.antt](checks/proofs/Coverage.antt) imports the [Rattle model](specs/Lib.antt). The theorem `Preserved` quantifies over normalized IPv4 packets and requires all five classifications to be valid and all three violation flags to be false.

1. The checker starts with full-width TCP and UDP boxes and a full-address ICMP box with zero ports. A cut takes the integers through `n` on one side and starts the other side at `n+1`. The proof of `join` places every packet from the parent into a child.
2. In each leaf, integer division by the CIDR block size preserves order. Endpoint comparisons establish that every rule always matches or never matches. An undecided rule makes the certificate fail.
3. Induction over ordered rules preserves first-match decisions and indices. The lemma `audit_same` lifts these equalities to the five-policy audit. Each leaf then needs one clean corner.
4. Induction over the tree yields `sound`. The theorem `certify` combines all three protocol roots. For a rejected change, `refute` uses a normalized violating packet to contradict `Preserved`.

The split tree is a proposal. Bad cuts cannot establish an unsafe change. The proof starts at the explicit policy values embedded in the AnTT file. The JSON parser, conversion to these values, invocation of the compiler and report serialization remain trusted code. Input hashes identify bytes and cannot establish translation correctness.

## Packet model

Addresses are unsigned 32-bit integers with the first octet in the high byte. For example, `192.0.2.10` is `0xc000020a`. Each rule matches one protocol, two IPv4 prefixes and, for TCP or UDP, two inclusive port intervals. The caller supplies a finite, ordered rule slice.

- CIDR prefix lengths range from 0 to 32. Nonzero host bits in the rule address are ignored.
- TCP (6) and UDP (17) accept any 16-bit port, including 0. Inverted intervals invalidate a rule.
- ICMP (1) has no ports. Use zero in both packet port fields and the full interval 0–65535 in both rule port fields. Other encodings are invalid. Type and code are outside this model.
- The caller must reject fragments and unsupported semantics before normalization. The interface has no fields for IPv6, NAT, routing, connection tracking, zones or interface identity. It cannot detect information a caller discards.

## API

[Executable source](src/lib.rt) · [AnTT definitions](specs/Lib.antt) · [Loop invariants](proofs/Invariants.antt)

`classify(&packet, &rules)` checks the packet and **the entire ACL** before returning the first matching rule. A malformed rule after a permit invalidates the whole ACL. Two linear passes use borrowed slices and fixed-size values. Classification performs no dynamic allocation.

| Decision | valid | permit | index |
| --- | --- | --- | --- |
| Invalid input | false | false | None |
| No match | true | false | None |
| Explicit deny | true | false | Some(zero-based index) |
| Explicit permit | true | true | Some(zero-based index) |

`audit_packet(&p, &current, &candidate, &exceptions, &management, &forbidden)` returns both decisions and independent violation flags. Each operator set is an ACL whose permitted packets define that set. Use an empty exception ACL for strict non-expansion. Keep these three operator ACLs independent of the candidate.

For one packet, let A, B, E, M and F be the five permit decisions in argument order. If any input is invalid, the audit has `valid = false` and the caller must reject the change. Interpret the flags only for a valid audit.

| Field | Condition |
| --- | --- |
| `unauthorized` | B and neither A nor E |
| `missing_management` | M and not B |
| `isolation_violation` | B and F, even when E also permits it |

## Offline semantic comparison

The independent [Python analyzer](scripts/acl_diff.py) takes the current ACL, the candidate and a **separate operator-controlled** file. It writes a JSON report to stdout. It cannot apply changes. Run from the project root with Python 3.10 or newer.

```sh
python3 -IB scripts/acl_diff.py examples/current.json examples/candidate.json --operator examples/operator.json
```

This example intentionally exits 1. It finds 4,294,967,296 newly permitted normalized packet headers, including the authorized exception. Its first unauthorized example goes to `192.0.2.0:443`. Use the empty current file as both ACLs for an equivalent pair, or add `--budget 40` to the original command to see an incomplete analysis.

- Each ACL is an ordered JSON array. TCP and UDP rules require exactly `action` (permit or deny), `protocol` (tcp or udp), `src` and `dst` (IPv4 CIDRs), `sport` and `dport` (inclusive integer pairs). For `icmp`, omit both port fields. See the [candidate](examples/candidate.json).
- The [operator file](examples/operator.json) must contain exactly three ACLs called `exceptions`, `management` and `forbidden`. Never accept this file from the candidate generator. ACLs have at most 1,024 rules each and files at most 1 MiB. Unknown fields, duplicate keys and invalid rules invalidate the entire input.
- The analyzer partitions each protocol into disjoint boxes. At each step it splits the current dimension at all interval starts and exclusive ends of the surviving rules. Membership in each rule is constant inside each final box. Ordered filtering preserves the winning rule. ICMP has just one normalized port pair. The report counts packet headers using integer volumes and serializes large counts as decimal strings.
- The default work budget is 1,000,000 with a maximum of 10,000,000. Each protocol filter, cut collection and subinterval filter charges one unit plus the number of rules examined. The analyzer discards partial results on exhaustion.
- Exit 0 (`PASS`) means the offline model found no invariant violation. Exit 1 (`FAIL`) includes a witness per violated invariant. Exit 2 (`UNKNOWN`) indicates invalid input or an incomplete comparison. Treat any error, absent report or unknown status as inconclusive. A permitted reduction can pass with `equivalent: false`. An unchanged forbidden flow can fail with `equivalent: true`.
- The report gives a witness for each nonempty change direction and identifies partially and fully shadowed candidate rules. An index of null means implicit deny. No rule is deleted automatically.

The Python traversal, volume counts, equivalence and shadowing reports have no machine-checked proof. Its standalone PASS is diagnostic only. Use `scripts/prove.py` to check the invariant claim with AnTT.

## Verify locally

Use Linux x86-64, Python 3.10 or newer, Bazel 9.3.1, a populated Bazel dependency cache and the Rattle module at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Point `RATTLE_ROOT` at the directory with Rattle's `MODULE.bazel` and prebuilt `build/rattle`. The verification script checks the source revision and compiler digest. It disables repository downloads and takes an exclusive lock for this workspace.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
./scripts/verify.sh
./scripts/verify.sh --netns
```

The first command checks the library contracts, theorems and typing evidence and runs a linked consumer with 39 checks. A second consumer encodes four decisions in its exit status. The script checks both executables against their Rattle verdicts. A negative control must fail to prove that an empty policy permits a TCP packet. Its expected diagnostic is in `.work/negative.log`.

The proof suite exercises all three protocols and all three violations. It requires rejection of a missing split, a false universal claim even with a complete partition, and a forged rule index.

The optional network check also needs util-linux, iproute2, nftables and unprivileged user and network namespaces. It runs the offline analysis tests, including exhaustive comparisons on small domains, then runs the [wire probe](wire/src/main.rt) and compares its decisions with actual UDP delivery and rule counters in a fresh loopback-only namespace. No host firewall changes or administrator access are required.

## Assurance boundary

The library uses total contracts, a recursive ordered specification and loop invariants for validation and classification. The implementation widens IPv4 values before shifting. The specification compares mathematical block numbers. The port predicate is checked against closed interval membership. The classifier contract covers the decision and winning index. Audit correctness is relative to the normalized input and supplied operator sets.

The evidence relies on the pinned compiler, proof checker, model and platform assumptions. The four network cases check a hand-written fixture. They do not prove equivalence of arbitrary Linux rulesets. This project is a research prototype with no deployment or release.

## License

[Apache License 2.0](LICENSE)
