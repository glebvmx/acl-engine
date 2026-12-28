# Verification guide

[Project](../README.md) · [Toolchain](#verify-locally) · [API](#api) · [Roadmap](../ROADMAP.md)

For the Go implementation see [Go verification](go.md). The commands on this page exercise the Python reference from the repository root. Its offline analyzer needs Python only. Machine checking also needs the pinned Rattle toolchain.

## Example

An operator permits new TCP access from `198.51.100.0/24` to `192.0.2.10:443`. The candidate opens `192.0.2.0/24` on port 443. The current ACL is empty.

| Destination | Current | Candidate | Authorized exception | Audit result |
| --- | --- | --- | --- | --- |
| 192.0.2.10:443 | Implicit deny | Permit, rule 0 | Yes | No violation for this packet |
| 192.0.2.11:443 | Implicit deny | Permit, rule 0 | No | Unauthorized expansion |

Both examples use source `198.51.100.1:4096`. See the executable [change checks](../checks/src/main.rt).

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

The report identifies the exact input snapshots, coverage proof and input decoder by SHA-256. It gives two local paths. The `certificate` file contains the numeric ACLs and their proof. The `binding` file contains the original decoded field values, a checked equality with those ACLs and the preservation or refutation theorem for the submitted data. Both files are needed to inspect a result. See the [accepted example](../checks/proofs/Certificate.antt) and [its binding](../checks/proofs/Binding.antt), or the [counterexample](../checks/proofs/Counterexample.antt) and [its binding](../checks/proofs/CounterexampleBinding.antt).

The analyzer and verifier have separate work accounting. Both default to 1,000,000 units and accept `--budget` up to 10,000,000. The verifier caps each ACL at 1,024 rules, all five together at 2,112 rules and the three positive proof trees together at 2,048 leaves. Use regular local files. The Bazel check has a 90-second timeout. On timeout or cancellation the supervisor stops the private process group containing the shell and build client before releasing the proof lock. A missing or rejected proof yields UNKNOWN. See [work accounting and measurements](scaling.md).

## Operation and witness selection

The library supplies `classify`. For whole policies, the semantic diff operation is [`acl_diff.py`](../scripts/acl_diff.py) and the verify-change operation is [`prove.py --operator`](../scripts/prove.py). They are repository commands, with separate work accounting. Treat an invalid input, replay mismatch, timeout or incomplete result as blocking. Even a diagnostic PASS with an equivalent pair of ACLs supplies no approval.

For fixed inputs, mode and work budget, the following order determines which examples can appear.

- The diagnostic scan visits TCP, UDP and ICMP in order. It takes ascending cuts on source address, destination address, source port and destination port. The lower corner of the first relevant cell is retained per change direction and violation type.
- [Certification](../scripts/certificate.py) first uses up to one eighth of the budget for distinct permit-rule lower corners, in forbidden, management and candidate order. It follows list order within each group. After finding a protected-set violation it skips candidate probing. The first witness per violation type is kept.
- If probing gives no witness, the proof tree visits protocols in the same order. For each dimension it tries the median internal boundary. It minimizes the number of crossing rules, then the number of boundaries, then the dimension in the order above. It descends through the lower child first and stops at the first violating leaf. The checker verifies the reported decisions against the original lists.

Witness order is local to each algorithm. Different budgets or modes can return different valid witnesses. Neither the Python enumeration order nor a claim of finding a globally minimal witness is part of the theorem.

## Check access equivalence

Use `--equivalent` to compare two ACLs. The first command below replaces one /24 source block with two /25 blocks. The second removes HTTPS access to the server.

```sh
python3 -BEs scripts/prove.py examples/approved.json examples/split.json --equivalent
python3 -BEs scripts/prove.py examples/approved.json examples/current.json --equivalent
```

| Exit | Result | Evidence |
| --- | --- | --- |
| 0 | EQUIVALENT | Both ACLs are valid and permit the same normalized packets. |
| 1 | DIFFERENT | AnTT checked a concrete packet with a changed verdict. See `changes.added` or `changes.removed`. |
| 2 | UNKNOWN | No conclusion. Input validation, work limits and proof checks still apply. |

The first command returns EQUIVALENT. A packet from `198.51.100.129` can match rule 1 instead of rule 0. Equivalence ignores winning indices and treats explicit and implicit denials alike. The second returns DIFFERENT with a removed permit to `192.0.2.10:443`. The checker can stop at one witness, so an absent direction does not prove that direction empty.

[PacketSets.antt](../checks/proofs/PacketSets.antt) represents a set by a membership predicate. Its laws quantify over the normalized IPv4 domain. The intersection of the two permit sets contains the retained packets. The two differences contain added and removed packets. The proof shows that these three sets are disjoint and recover both permit sets. It also derives the exception, management and isolation obligations from a successful operator check.

For equivalence, empty exceptions prohibit additions. Using the entire current ACL as required access prohibits removals. The forbidden ACL is empty. The theorems `same_access` and `both_ways` connect this construction to pointwise equality in both directions. Both submitted ACLs can contain 1,024 rules. The derived management list costs traversal and proof work but consumes no additional input slots. The five operator inputs retain the aggregate limit of 2,112 rules. Use `--budget 5000000` to reproduce the full-size comparison tests. Complex policies may still exhaust the budget.

**Keep the checks separate.** Two identical ACLs can both violate isolation. Select `--operator` to check an operator policy. The CLI requires exactly one mode.

## Check one rule for shadowing

Pass an ACL and a zero-based index. This check includes earlier denials because first match stops on either action. The [example](../examples/shadow.json) contains a denial for half a source subnet, a permit for the entire subnet, a denial for the other half and an unrelated ICMP rule.

```sh
python3 -BEs scripts/shadow.py examples/shadow.json 1
python3 -BEs scripts/shadow.py examples/shadow.json 2
python3 -BEs scripts/shadow.py examples/shadow.json 3
```

| Index | Result | What AnTT checks |
| --- | --- | --- |
| 1 | PARTIAL | The earlier deny takes `198.51.100.0`. The selected rule wins for `198.51.100.128`. Both packets match the selected rule. |
| 2 | FULL | Every packet matching the selected rule matches some earlier rule. Removing index 2 preserves the permit set. |
| 3 | NONE | No earlier rule overlaps the ICMP rule. |

All three findings exit 0. An incomplete check, invalid ACL, out-of-range index or insufficient budget yields UNKNOWN and exits 2. The default and maximum work budgets are the same as for access equivalence. The initial scan charges the rule count plus the prefix length. All rules must validate, even those following the selected rule.

[Shadow.antt](../checks/proofs/Shadow.antt) checks the union of earlier match regions by treating each earlier action as a permit. The coverage proof establishes containment for FULL or disjointness for NONE. PARTIAL needs a blocked packet and a second packet that wins at the requested index. The binding checks the original ordered list against the submitted values and proves the selected position.

For FULL, `removal` certifies permit-set equality after dropping that one rule. The `removal_index` theorem preserves earlier winners and implicit deny. A winner in the suffix moves down by one, so the ICMP rule in the example would become rule 2. The checker leaves the file intact. Review any external references to rule numbers and check the edited ACL against the operator policy before applying it. A PARTIAL or NONE result alone cannot settle whether the same action later in the list makes a rule redundant.

## What the proof covers

[Coverage.antt](../checks/proofs/Coverage.antt) imports the [Rattle model](../specs/Lib.antt). The theorem `Preserved` quantifies over normalized IPv4 packets and requires all five classifications to be valid and all three violation flags to be false.

1. The checker starts with full-width TCP and UDP boxes and a full-address ICMP box with zero ports. A cut takes the integers through `n` on one side and starts the other side at `n+1`. The proof of `join` places every packet from the parent into a child.
2. In each leaf, integer division by the CIDR block size preserves order. Endpoint comparisons establish whether a rule always matches or never matches. A proven miss allows the next rule to be considered. A proven match settles the decision and lets the leaf ignore any remaining rules in that ACL. An undecided rule before the winner requires another split. Validation and the input equality check still include the whole list.
3. Induction over ordered rules preserves first-match decisions and indices. The lemma `audit_same` lifts these equalities to the five-policy audit. Each leaf then needs one clean corner.
4. Induction over the tree yields `sound`. The theorem `certify` combines all three protocol roots. For a rejected change, `refute` uses a normalized violating packet to contradict `Preserved`.

## How input values reach the theorem

The checker reads each JSON file once. Two paths consume the same immutable bytes.

1. The analyzer computes numeric networks and half-open intervals and proposes a certificate.
2. [The input adapter](../scripts/input_model.py) separately loads the snapshots with duplicate-key rejection. It copies the decoded CIDR strings, protocols, actions and inclusive port pairs into ordered AnTT records. This path does not use the analyzer's IP parsing, range conversion or rule objects.
3. [Input.antt](../checks/proofs/Input.antt) parses decimal octets and prefix lengths, computes the network base, validates actions and protocols and checks the port encoding. Its `ReadAs` proposition requires both valid inputs and structural equality of all five lists with the certificate. Reordering a rule or removing a shadowed entry breaks the equality even if packet decisions would stay the same. Different host bits in the same CIDR are intentionally equivalent.
4. The binding transports the proved claim across that equality. For every reported violation, it also checks the returned packet against the certificate packet and proves the violation, both actions and both rule indices for that packet. A change to the reported port, action or index with an unchanged certificate yields UNKNOWN. This check covers differences reported by `--equivalent` too. The verifier may stop after one violation. Use the diagnostic comparison to search for other violation types.

AnTT starts at the decoded field values. The shared Python JSON library, the projection of keys and literals into those records, local compiler invocation and report serialization remain trusted. The proof does not parse raw UTF-8 JSON, authenticate the operator or guarantee that input files stay unchanged after reading. Compare the input hashes before reusing a result.

## Packet model

Addresses are unsigned 32-bit integers with the first octet in the high byte. For example, `192.0.2.10` is `0xc000020a`. Each rule matches one protocol, two IPv4 prefixes and, for TCP or UDP, two inclusive port intervals. The caller supplies a finite, ordered rule slice.

- CIDR prefix lengths range from 0 to 32. Nonzero host bits in the rule address are ignored.
- TCP (6) and UDP (17) accept any 16-bit port, including 0. Inverted intervals invalidate a rule.
- ICMP (1) has no ports. Use zero in both packet port fields and the full interval 0–65535 in both rule port fields. Other encodings are invalid. Type and code are outside this model.
- The caller must reject fragments and unsupported semantics before normalization. The interface has no fields for IPv6, NAT, routing, connection tracking, zones or interface identity. It cannot detect information a caller discards.

## API

[Executable source](../src/lib.rt) · [AnTT definitions](../specs/Lib.antt) · [Loop invariants](../proofs/Invariants.antt)

`classify(&packet, &rules)` checks the packet and **the entire ACL** before returning the first matching rule. A malformed rule after a permit invalidates the whole ACL. Two linear passes use borrowed slices and fixed-size values. Classification performs no dynamic allocation.

For repeated lookups, `let acl = prepare(&rules);` checks the entire slice once. Inspect `acl.is_valid()` before using it. Even if a caller skips that check, an invalid policy produces the invalid decision for every packet. The view holds a shared borrow and the validation bit. Its private fields and checked invariant tie that bit to the same immutable rules. Prepare a fresh view after changing the rules.

```rust
let acl = prepare(&rules);
let first_packet = acl.classify(&a);
let second_packet = acl.classify(&b);
```

Both entry points have the same AnTT contract, `specs.classify`, including validity and the original zero-based index. Each prepared lookup still validates its packet. It scans until the first match without allocating or copying the ACL. For a valid list of N rules and K valid packets this saves (K − 1) × N validation checks. The worst-case lookup remains linear.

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

## Indexed lookups

A prepared ACL can cache a starting position for a protocol and destination subnet. For instance, this view selects TCP packets for `192.0.2.0/24`.

```rust
let acl = prepare(&rules);
let web = acl.index(TCP, 0xc0000200, 24);
let decision = web.classify(&packet);
```

Use prefix zero for a protocol-only index. Each `Indexed` value stores one key and one offset together with the borrowed ACL and validation bit. Callers choose which keys to cache. Construction scans to the first possible overlap. Lookups outside the key use the full prepared list. A hint wider than 32 bits never hits. An invalid rule anywhere still invalidates the policy.

The [proof](../proofs/Indexed.antt) compares the two destination addresses at the shorter prefix length. If a packet matches both networks they must agree on those bits. An overlapping rule stops the scan regardless of its action, source or ports. Induction proves that dropping only earlier misses and adding the same offset to the initial rule number preserves the whole decision. The [loop invariant](../proofs/Invariants.antt) bounds the slice operation and index arithmetic. Lookup uses fixed-size values without heap allocation.

### Comparison with the linear classifier

The [EDGE-IN consumer](../scripts/index_fixture.py) checks the approved 131-rule fixture during `scripts/verify.sh`. Both probes use source port 4321. The HTTPS source is `198.51.100.1` and the DNS source is `203.0.113.1`. All three paths permit both packets at the same original indices.

| Destination | Winner | Linear visits | Protocol visits | Protocol + CIDR visits |
| --- | ---: | ---: | ---: | ---: |
| TCP 192.0.2.10:443 | 129 | 130 | 130 | 1 with 192.0.2.0/24 |
| UDP 192.0.2.53:53 | 130 | 131 | 130 | 1 with 192.0.2.53/32 |

Visits count match attempts through the winner, computed as `winner + 1 - offset` from the checked offsets. These counts exclude preparation, index construction and the per-packet key test. They measure work in the scan, without making a latency claim. A leading broad rule can reduce the benefit to zero. The [small fixtures](../checks/src/main.rt) also cover a narrower earlier deny, a wider fallback rule, a completely skipped list, misses, invalid packets and malformed policies.

## Offline semantic comparison

The independent [Python analyzer](../scripts/acl_diff.py) takes the current ACL, the candidate and a **separate operator-controlled** file. It writes a JSON report to stdout. It cannot apply changes. Run from the project root with Python 3.10 or newer.

```sh
python3 -IB scripts/acl_diff.py examples/current.json examples/candidate.json --operator examples/operator.json
```

This example intentionally exits 1. It finds 4,294,967,296 newly permitted normalized packet headers, including the authorized exception. Its first unauthorized example goes to `192.0.2.0:443`. Use the empty current file as both ACLs for an equivalent pair, or add `--budget 40` to the original command to see an incomplete analysis.

- Each ACL is an ordered JSON array. TCP and UDP rules require exactly `action` (permit or deny), `protocol` (tcp or udp), `src` and `dst` (IPv4 CIDRs), `sport` and `dport` (inclusive integer pairs). For `icmp`, omit both port fields. See the [candidate](../examples/candidate.json).
- The [operator file](../examples/operator.json) must contain exactly three ACLs called `exceptions`, `management` and `forbidden`. Never accept this file from the candidate generator. ACLs have at most 1,024 rules each and files at most 1 MiB. Unknown fields, duplicate keys and invalid rules invalidate the entire input.
- The analyzer partitions each protocol into disjoint boxes. At each step it splits the current dimension at all interval starts and exclusive ends of the surviving rules. Membership in each rule is constant inside each final box. Ordered filtering preserves the winning rule. ICMP has just one normalized port pair. The report counts packet headers using integer volumes and serializes large counts as decimal strings.
- The default work budget is 1,000,000 with a maximum of 10,000,000. Each protocol filter, cut collection and subinterval filter charges one unit plus the number of rules examined. The analyzer discards partial results on exhaustion.
- Exit 0 (`PASS`) means the offline model found no invariant violation. Exit 1 (`FAIL`) includes a witness per violated invariant. Exit 2 (`UNKNOWN`) indicates invalid input or an incomplete comparison. Treat any error, absent report or unknown status as inconclusive. A permitted reduction can pass with `equivalent: false`. An unchanged forbidden flow can fail with `equivalent: true`.
- The report gives a witness for each nonempty change direction and identifies partially and fully shadowed candidate rules. An index of null means implicit deny. No rule is deleted automatically.

The Python traversal, volume counts, equivalence and shadowing reports have no machine-checked proof. Its standalone PASS is diagnostic only. Use `scripts/prove.py` to check the invariant claim with AnTT.

## Dual-stack reference domain

[Network.antt](../checks/proofs/Network.antt) defines the domain for [offline dual-stack verification](profile.md). The Rattle classifier, Go adapter and generated Linux table remain IPv4-only. They cannot authorize IPv6 changes.

Headers and rule predicates carry the IP version explicitly. The domain uses mathematical naturals in network byte order. IPv4 addresses must fit 32 bits and IPv6 addresses must fit 128 bits. A prefix of length `k` selects equal integer block numbers after division by `2^(width-k)`. The prefix length must be in the inclusive interval from zero to the address width. Matching assumes valid headers and a fully validated rule list.

| Field | Valid values |
| --- | --- |
| IP version | 4 or 6. The packet and rule must have the same version. |
| TCP and UDP | Protocol 6 or 17. Source and destination ports range from 0 through 65535. Rule endpoints are inclusive and ordered. |
| ICMP | Protocol 1 for IPv4 or 58 for IPv6. Normalize both packet ports to zero and both rule intervals to the full range. Type and code are outside this profile. |
| Fragments | Reject any visible IPv4 fragment or IPv6 fragment header, including an atomic fragment. Require a complete transport header. |

An input adapter must establish the family, fragment flag and complete-header assumption before evaluating the predicate. Incomplete or unsupported inputs must give UNKNOWN. The model cannot infer fragmentation that is no longer observable after reassembly.

The theorem `ipv4_match` establishes equality with the existing IPv4 matching predicate. `family_separation` and `fragment_excluded` cover cross-family matches and the invalidity of fragmented packets. The [boundary generator](../scripts/network_fixture.py) adds 512 closed checks at every IPv6 prefix length using Python's `ipaddress` as an independent reference. A deliberately false /65 claim must fail in the temporary consumer. These checks do not yet establish ordered dual-stack policy equivalence or kernel behavior.

## Verify locally

Use Linux x86-64, Python 3.10 or newer, Bazel 9.3.1, a populated Bazel dependency cache and [the pinned Rattle revision](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) at `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Point `RATTLE_ROOT` at the directory with Rattle's `MODULE.bazel` and prebuilt `build/rattle`. The verification script checks the source revision and compiler digest. It disables repository downloads and takes an exclusive lock for this workspace.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
./scripts/verify.sh
./scripts/verify.sh --netns
```

The first verification run checks the library contracts, theorems and typing evidence and runs a linked consumer with 67 checks. A second consumer encodes four decisions in its exit status. The script checks both executables against their Rattle verdicts. A negative control must fail to prove that an empty policy permits a TCP packet. Its expected diagnostic is in `.work/negative.log`. A [false index claim](../scripts/reject_index.rt) must fail when it treats the first match in a suffix as rule zero. A [borrow check](../scripts/reject_mutation.rt) must fail specifically at the assignment to a borrowed rule before the next prepared lookup. See `.work/negative_mutation.log`.

The proof suite exercises all three protocols, all 33 IPv4 prefix lengths and all three violations. It also tries to reuse a correct proof with eight modified inputs. It requires rejection of a missing split, a false universal claim even with a complete partition, and a forged rule index.

The optional network check also needs Go 1.22 or newer, util-linux, iproute2, ping, nftables with JSON batch support and unprivileged user and network namespaces. It runs the offline analysis tests, including exhaustive comparisons on small domains, then runs the [wire probe](../wire/src/main.rt) and compares its indexed classifier decisions with actual UDP delivery and rule counters in a fresh loopback-only namespace. No host firewall changes or administrator access are required.

Both modes build an [external Rattle consumer](library.md) against the standalone source set and run the offline proof tests. The same `./scripts/verify.sh --netns` command runs [Go vet, live verification and both rollback tests](linux.md#reproduce-the-go-and-rollback-tests). A skipped integration test prevents publication of the completion marker.

The extended kernel fixtures need veth, IPIP, IPv6, conntrack and NAT support in disposable namespaces. They include a router and two endpoints, route withdrawals and the [single-use backend matrix](backend.md). These requirements apply to the test environment only.

## Assurance boundary

The library uses total contracts, a recursive ordered specification and loop invariants for validation and classification. The implementation widens IPv4 values before shifting. The specification compares mathematical block numbers. The port predicate is checked against closed interval membership. The classifier contract covers the decision and winning index. Audit correctness is relative to the normalized input and supplied operator sets.

The [published library](library.md#install-version-002) contains the typed IPv4 implementation, specifications and proofs. The evidence relies on the pinned compiler, proof checker, model and platform assumptions. The [Linux checks](linux.md) compare generated tables with the ACL and test TCP, UDP and ICMP in isolation. The [backend proof](backend.md#what-is-proved) covers a specific normalized input chain. Parsing, generation of raw JSON, execution by the kernel, host integration and deployment remain outside the proof. See the [v0.0.2 evidence review](review-v0.0.2.md) for the scope of each claim.

## License

[Apache License 2.0](../LICENSE)
