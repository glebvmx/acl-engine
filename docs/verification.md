# Verification guide

[Project](../README.md) · [Toolchain](#verify-locally) · [API](#api) · [Roadmap](../ROADMAP.md)

Build the [Go command](go.md#commands) once and run the examples from the repository root. The diagnostic scan works offline. Machine checking also needs the pinned Rattle toolchain.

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
.work/acl verify examples/current.json examples/approved.json examples/operator.json
.work/acl verify examples/current.json examples/candidate.json examples/operator.json
```

| Exit | Result | Meaning |
| --- | --- | --- |
| 0 | PASS | AnTT checked the preservation theorem for the five normalized ACLs. |
| 1 | FAIL | AnTT checked a specific violation, the old and new decisions and both rule indices. |
| 2 | UNKNOWN | Input, budget, lock, toolchain or proof checking prevented a result. |

The first command proves the permitted change to a single host. The second intentionally exits 1. Its witness uses source `198.51.100.0:0` and destination `192.0.2.0:443`. Port zero and subnet base addresses are valid header values in this model. Every other process exit or missing report is inconclusive. No command commits a configuration.

Both [v2 reports](go.md#verification-reports) include SHA-256 digests for the three inputs, the core specification, the packaged Coverage and PacketSets models, the local Input model and both generated proofs. Find the proofs under `.work/<digest>.antt`. PASS adds the transaction and its digest. FAIL supplies the proof paths and checked violations. The `certificate` file contains the numeric ACLs and their proof. The `binding` file contains the original decoded field values, a checked equality with those ACLs and the preservation or refutation theorem for the submitted data. Both files are needed to inspect a result. See the [accepted example](../checks/proofs/Certificate.antt) and [its binding](../checks/proofs/Binding.antt), or the [counterexample](../checks/proofs/Counterexample.antt) and [its binding](../checks/proofs/CounterexampleBinding.antt).

The analyzer and verifier have separate work accounting. Both default to 1,000,000 units and accept `--budget` up to 10,000,000. The verifier caps each ACL at 1,024 rules, all five together at 2,112 rules and the three positive proof trees together at 2,048 leaves. Use regular local files. The Bazel check has a 90-second timeout. On timeout or cancellation the supervisor stops the private process group containing the shell and build client before releasing the proof lock. A missing or rejected proof yields UNKNOWN. See [work accounting and measurements](scaling.md).

## Operation and witness selection

The library supplies `classify`. For whole policies, the semantic diff operation is [`acl diff`](../control/diff.go) and the verify-change operation is [`acl verify`](../control/verify.go). They are repository commands, with separate work accounting. Treat an invalid input, replay mismatch, timeout or incomplete result as blocking. A diagnostic result cannot authorize a transaction.

For fixed inputs, mode and work budget, the following order determines which examples can appear.

- The diagnostic scan visits TCP, UDP and ICMP in order. It takes ascending cuts on source address, destination address, source port and destination port. The lower corner of the first relevant cell is retained per change direction and violation type.
- [Certification](../control/partition.go) first uses up to one eighth of the budget for distinct permit-rule lower corners, in forbidden, management and candidate order. It follows list order within each group. After finding a protected-set violation it skips candidate probing. The first witness per violation type is kept.
- If probing gives no witness, the proof tree visits protocols in the same order. For each dimension it tries the median internal boundary. It minimizes the number of crossing rules, then the number of boundaries, then the dimension in the order above. It descends through the lower child first and stops at the first violating leaf. The checker verifies the reported decisions against the original lists.

Witness order is local to each algorithm. Different budgets or modes can return different valid witnesses. The theorem makes no claim about enumeration order or global minimality.

## Check access equivalence

Use `acl equivalent` to compare two ACLs. The first command below replaces one /24 source block with two /25 blocks. The second removes HTTPS access to the server.

```sh
.work/acl equivalent examples/approved.json examples/split.json
.work/acl equivalent examples/approved.json examples/current.json
```

| Exit | Result | Evidence |
| --- | --- | --- |
| 0 | EQUIVALENT | Both ACLs are valid and permit the same normalized packets. |
| 1 | DIFFERENT | AnTT checked a concrete packet with a changed verdict. See `changes.added` or `changes.removed`. |
| 2 | UNKNOWN | No conclusion. Input validation, work limits and proof checks still apply. |

The first command returns EQUIVALENT. A packet from `198.51.100.129` can match rule 1 instead of rule 0. Equivalence ignores winning indices and treats explicit and implicit denials alike. The second returns DIFFERENT with a removed permit to `192.0.2.10:443`. The checker can stop at one witness, so an absent direction does not prove that direction empty.

[PacketSets.antt](../specs/PacketSets.antt) represents a set by a membership predicate. Its laws quantify over the normalized IPv4 domain. The intersection of the two permit sets contains the retained packets. The two differences contain added and removed packets. The proof shows that these three sets are disjoint and recover both permit sets. It also derives the exception, management and isolation obligations from a successful operator check.

For equivalence, empty exceptions prohibit additions. Using the entire current ACL as required access prohibits removals. The forbidden ACL is empty. The theorems `same_access` and `both_ways` connect this construction to pointwise equality in both directions. Both submitted ACLs can contain 1,024 rules. The derived management list costs traversal and proof work but consumes no additional input slots. The five operator inputs retain the aggregate limit of 2,112 rules. Use `-budget 5000000` after `equivalent` to reproduce the full-size comparison tests. Complex policies may still exhaust the budget.

**Keep the checks separate.** Two identical ACLs can both violate isolation. Select `acl verify` to check an operator policy. The CLI requires exactly one mode.

## Check one rule for shadowing

Pass an ACL and a zero-based index. This check includes earlier denials because first match stops on either action. The [example](../examples/shadow.json) contains a denial for half a source subnet, a permit for the entire subnet, a denial for the other half and an unrelated ICMP rule.

```sh
.work/acl shadow examples/shadow.json 1
.work/acl shadow examples/shadow.json 2
.work/acl shadow examples/shadow.json 3
```

| Index | Result | What AnTT checks |
| --- | --- | --- |
| 1 | PARTIAL | The earlier deny takes `198.51.100.0`. The selected rule wins for `198.51.100.128`. Both packets match the selected rule. |
| 2 | FULL | Every packet matching the selected rule matches some earlier rule. Removing index 2 preserves the permit set. |
| 3 | NONE | No earlier rule overlaps the ICMP rule. |

All three findings exit 0. An incomplete check, invalid ACL, out-of-range index or insufficient budget yields UNKNOWN and exits 2. The default and maximum work budgets are the same as for access equivalence. The initial scan charges the rule count plus the prefix length. All rules must validate, even those following the selected rule.

[Shadow.antt](../specs/Shadow.antt) checks the union of earlier match regions by treating each earlier action as a permit. The coverage proof establishes containment for FULL or disjointness for NONE. PARTIAL needs a blocked packet and a second packet that wins at the requested index. The binding checks the original ordered list against the submitted values and proves the selected position.

For FULL, `removal` certifies permit-set equality after dropping that one rule. The `removal_index` theorem preserves earlier winners and implicit deny. A winner in the suffix moves down by one, so the ICMP rule in the example would become rule 2. The checker leaves the file intact. Review any external references to rule numbers and check the edited ACL against the operator policy before applying it. A PARTIAL or NONE result alone cannot settle whether the same action later in the list makes a rule redundant.

## What the proof covers

[Coverage.antt](../specs/Coverage.antt) imports the [Rattle model](../specs/Lib.antt). The theorem `Preserved` quantifies over normalized IPv4 packets and requires all five classifications to be valid and all three violation flags to be false.

1. The checker starts with full-width TCP and UDP boxes and a full-address ICMP box with zero ports. A cut takes the integers through `n` on one side and starts the other side at `n+1`. The proof of `join` places every packet from the parent into a child.
2. In each leaf, integer division by the CIDR block size preserves order. Endpoint comparisons establish whether a rule always matches or never matches. A proven miss allows the next rule to be considered. A proven match settles the decision and lets the leaf ignore any remaining rules in that ACL. An undecided rule before the winner requires another split. Validation and the input equality check still include the whole list.
3. Induction over ordered rules preserves first-match decisions and indices. The lemma `audit_same` lifts these equalities to the five-policy audit. Each leaf then needs one clean corner.
4. Induction over the tree yields `sound`. The theorem `certify` combines all three protocol roots. For a rejected change, `refute` uses a normalized violating packet to contradict `Preserved`.

## How input values reach the theorem

The checker reads each JSON file once. Two paths consume the same immutable bytes.

1. The analyzer computes numeric networks and half-open intervals and proposes a certificate.
2. [The input adapter](../control/terms.go) reads the snapshots again after strict duplicate-key validation. It copies the decoded CIDR strings, protocols, actions and inclusive port pairs into ordered AnTT records. This path does not use the analyzer's IP parsing, range conversion or rule objects.
3. [Input.antt](../checks/proofs/Input.antt) parses decimal octets and prefix lengths, computes the network base, validates actions and protocols and checks the port encoding. Its `ReadAs` proposition requires both valid inputs and structural equality of all five lists with the certificate. Reordering a rule or removing a shadowed entry breaks the equality even if packet decisions would stay the same. Different host bits in the same CIDR are intentionally equivalent.
4. The binding transports the proved claim across that equality. For every reported violation, it also checks the returned packet against the certificate packet and proves the violation, both actions and both rule indices for that packet. A change to the reported port, action or index with an unchanged certificate yields UNKNOWN. This check covers differences reported by `acl equivalent` too. The verifier may stop after one violation. Use the diagnostic comparison to search for other violation types.

AnTT starts at the decoded field values. Go's `encoding/json` library, the projection of keys and literals into those records, local compiler invocation and report serialization remain trusted. The proof does not parse raw UTF-8 JSON, authenticate the operator or guarantee that input files stay unchanged after reading. Compare the input hashes before reusing a result.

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

The [EDGE-IN consumer](../control/fixtures_test.go) checks the approved 131-rule fixture during `scripts/verify.sh`. Both probes use source port 4321. The HTTPS source is `198.51.100.1` and the DNS source is `203.0.113.1`. All three paths permit both packets at the same original indices.

| Destination | Winner | Linear visits | Protocol visits | Protocol + CIDR visits |
| --- | ---: | ---: | ---: | ---: |
| TCP 192.0.2.10:443 | 129 | 130 | 130 | 1 with 192.0.2.0/24 |
| UDP 192.0.2.53:53 | 130 | 131 | 130 | 1 with 192.0.2.53/32 |

Visits count match attempts through the winner, computed as `winner + 1 - offset` from the checked offsets. These counts exclude preparation, index construction and the per-packet key test. They measure work in the scan, without making a latency claim. A leading broad rule can reduce the benefit to zero. The [small fixtures](../checks/src/main.rt) also cover a narrower earlier deny, a wider fallback rule, a completely skipped list, misses, invalid packets and malformed policies.

### Lookup measurements

[TestLookupCosts](../control/lookup_test.go) runs the actual Rattle library. On this fixture, indexing helps a late hit or a miss inside the bucket. A packet outside the bucket pays for a key check and then scans from rule zero. The prepared path was faster for both such packets.

| TCP destination | Result | Linear ns/op | Prepared ns/op | Indexed ns/op |
| --- | --- | ---: | ---: | ---: |
| 192.0.2.1 port 443 | Deny at 0 | 44.24 | 3.65 | 4.91 |
| 192.0.2.8 port 443 | Permit at 7 | 52.78 | 12.58 | 13.99 |
| 192.0.2.16 port 443 | Permit at 15 | 62.04 | 23.35 | 5.23 |
| 192.0.2.16 port 444 | Implicit deny | 63.79 | 23.19 | 4.85 |

The 16 ordered rules match TCP destination port 443 at consecutive /32 hosts from 192.0.2.1 through 192.0.2.16. Only the first rule denies. All sources and source ports match. The packet source is 203.0.113.1 port 4321. The index covers TCP to 192.0.2.16/32 and skips 15 rules. The generated rule text has SHA-256 `4a01b07b98f50fd9f1a0cbbfeaabbfddbc1e4de00bd10c9ebb54ad8dbb5c8491`.

| Input to one lookup | View size | One-time work measured separately |
| --- | ---: | --- |
| Borrowed slice | 16 bytes | Validation occurs during each linear lookup |
| Prepared view | 24 bytes | 34.13 ns to validate and prepare |
| Indexed view | 32 bytes | 15.63 ns to build one bucket from a prepared view |

All three borrow the same 320 bytes of rules. Each packet occupies 16 bytes and each decision 24 bytes. The clients check the target layouts with `size_of_val`. These are type sizes. Compiler register allocation, stack high-water marks and process RSS are outside this comparison. See the [inspection of allocation paths](review-v0.0.2.md#lookup-evidence).

Run from the repository root with the [verification environment](#verify-locally).

```sh
sha256sum src/lib.rt control/lookup_test.go
(cd control && go test -count=1 -v -run '^TestLookupCosts$' .)
```

The source digests for this sample are `1677e6c5592074faf3244b882cbf6a97645906f814f965b48fb6f64fc35d5ee1` and `83b91901121790dde58621d65870ea89e1b433734d4cddc04a350055f46b853b`, respectively. The run used Linux x86-64, an AMD Ryzen 9 5900X, Go 1.24.4 and the pinned Rattle compiler.

Inspection of the emitted x86-64 loops found a call to the classifier, the prepared scan or the indexed classifier on every iteration. The construction loops invoked policy validation and bucket selection respectively. The [allocation check](review-v0.0.2.md#lookup-evidence) also covered the library functions linked into all 14 clients.

Each of the 14 clients must match its checked verdict. The driver discards one warm-up round, rotates the starting case and measures seven batches of 1,048,576 operations per client. The tables give median elapsed batch time divided by the operation count. Build time is excluded. Each batch includes one process launch and setup. Each lookup checks validity, action and the absolute winning index or its absence. The driver logs all sample durations. These warm, repeated-key measurements have no pass threshold and do not predict tail latency under production traffic.

## Offline semantic comparison

The independent [Go analyzer](../control/diff.go) takes the current ACL, the candidate and a **separate operator-controlled** file. It writes a JSON report to stdout. It cannot apply changes. Run from the project root.

```sh
.work/acl diff examples/current.json examples/candidate.json examples/operator.json
```

This example intentionally exits 1. It finds 4,294,967,296 newly permitted normalized packet headers, including the authorized exception. Its first unauthorized example goes to `192.0.2.0:443`. Use the empty current file as both ACLs for an equivalent pair, or insert `-budget 40` after `diff` to see an incomplete analysis.

- Each ACL is an ordered JSON array. TCP and UDP rules require exactly `action` (permit or deny), `protocol` (tcp or udp), `src` and `dst` (IPv4 CIDRs), `sport` and `dport` (inclusive integer pairs). For `icmp`, omit both port fields. See the [candidate](../examples/candidate.json).
- The [operator file](../examples/operator.json) must contain exactly three ACLs called `exceptions`, `management` and `forbidden`. Never accept this file from the candidate generator. ACLs have at most 1,024 rules each and files at most 1 MiB. Unknown fields, duplicate keys and invalid rules invalidate the entire input.
- The analyzer partitions each protocol into disjoint boxes. At each step it splits the current dimension at all interval starts and exclusive ends of the surviving rules. Membership in each rule is constant inside each final box. Ordered filtering preserves the winning rule. ICMP has just one normalized port pair. The report counts packet headers using integer volumes and serializes large counts as decimal strings.
- The default work budget is 1,000,000 with a maximum of 10,000,000. Each protocol filter, cut collection and subinterval filter charges one unit plus the number of rules examined. The analyzer discards partial results on exhaustion.
- A diagnostic report identifies itself with `kind: diagnostic` and omits `status`. Exit 0 means the offline scan found no invariant violation. Exit 1 includes a witness per violated invariant. Exit 2 (`UNKNOWN`) indicates invalid input or an incomplete comparison. Treat any error, absent report or unknown status as inconclusive. A permitted reduction can pass with `equivalent: false`. An unchanged forbidden flow can fail with `equivalent: true`.
- The report gives a witness for each nonempty change direction and identifies partially and fully shadowed candidate rules. An index of null means implicit deny. No rule is deleted automatically.

The bulk scan, its volume counts and shadow labels are diagnostic. For independently checked sums use [`acl measure`](go.md#checked-volumes). Use `acl verify` for the invariant proof and `acl equivalent` to prove equality of permit sets. Use `acl shadow` for one rule or [`acl shadows`](go.md#check-every-rule) to check every position against the complete list of shadow labels.

### Work and retained regions

The [diagnostic scan](../control/diff.go) charges work before descending. It streams cells through four dimensions, retaining the active path and rule subsets. The cell count measures completed visits. The [certificate search](../control/partition.go) separately charges probes, tree visits and final checks. Its three roots share a limit of 2,048 positive leaves. An exhausted budget or leaf limit discards the partial certificate. On a complete positive tree with L leaves across three nonempty roots there are L − 3 binary cuts.

[TestBudgetsAndReplay](../control/analysis_test.go) isolates the TCP tree for one deny rule at both maximum addresses and ports. Four cuts produce five leaves and cost 80 work units in this traversal. One unit less fails without returning a tree. A different input exceeds the leaf limit even with the maximum work budget. These counters do not measure peak heap usage or simultaneous temporary regions.

## Dual-stack reference domain

[Network.antt](../checks/proofs/Network.antt) connects [offline dual-stack verification](profile.md) to the [Core specification](../specs/Lib.antt). The [Rattle library](../src/lib.rt) exposes `mixed_classify` and `prepare_mixed` for both families. Go supports dual-stack `profile` and `profile-measure` offline. The original IPv4 APIs and the [live Linux transaction](linux.md) remain IPv4-only. See the [standards matrix](RFC.md) for the adapter assumptions.

Headers and rule predicates carry the IP version explicitly. The domain uses mathematical naturals in network byte order. IPv4 addresses must fit 32 bits and IPv6 addresses must fit 128 bits. A prefix of length `k` selects equal integer block numbers after division by `2^(width-k)`. The prefix length must be in the inclusive interval from zero to the address width. Matching assumes valid headers and a fully validated rule list.

| Field | Valid values |
| --- | --- |
| IP version | 4 or 6. The packet and rule must have the same version. |
| TCP and UDP | Protocol 6 or 17. Source and destination ports range from 0 through 65535. Rule endpoints are inclusive and ordered. |
| ICMP | Protocol 1 for IPv4 or 58 for IPv6. Normalize both packet ports to zero and both rule intervals to the full range. Type and code are outside this profile. |
| Fragments | Reject any visible IPv4 fragment or IPv6 fragment header, including an atomic fragment. Require a complete transport header. |

An input adapter must establish the family, fragment flag and complete-header assumption before evaluating the predicate. Incomplete or unsupported inputs must give UNKNOWN. The model cannot infer fragmentation that is no longer observable after reassembly.

The theorem `ipv4_match` establishes equality with the existing IPv4 matching predicate. `family_separation` and `fragment_excluded` cover cross-family matches and the invalidity of fragmented packets. The [boundary generator](../control/fixtures_test.go) adds 512 closed checks across all IPv6 prefix lengths using Go's `net/netip` as an independent reference. A deliberately false /65 claim must fail in the temporary consumer.

[ProfileMeasure.antt](../checks/proofs/ProfileMeasure.antt) proves that projecting interface guards into Core slots preserves order and decisions. Its `agreement` and `measured` results connect the profile audit to [exact mixed counts](core-v0.0.4.md). These claims depend on normalized inputs. Kernel parsing and reassembly remain outside the proofs.

## Verify locally

Use Linux x86-64, Go 1.22 or newer, Bazel 9.3.1, a populated Bazel dependency cache and [the pinned Rattle revision](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) at `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Set `RATTLE_ROOT` to the absolute path of the directory with Rattle's `MODULE.bazel` and prebuilt `build/rattle`. The verification script checks the source revision and the exact SHA-256 of the prebuilt compiler. It disables repository downloads and takes an exclusive lock for this workspace.

The Engine 0.0.19 checkout uses the offline control A build of Rattle. Its `build/rattle` must have SHA-256 `d1f3a4fe775e090cf5aea9930d5a35e694679372661772f3e90e0321d9f6937f`. Matching the source revision alone is insufficient. Use a separate checkout to reproduce older engine results. The engine source distribution does not include the compiler. A change of toolchain requires fresh verification and new live approvals.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
./scripts/verify.sh
./scripts/verify.sh --go
./scripts/verify.sh --netns
```

Go runs the two packages serially with a 75-minute timeout per package. Individual proof checks retain their 90-second deadline. A package timeout fails the run even if all earlier checks passed.

The first verification run checks the library contracts, theorems and typing evidence and runs a linked consumer with 67 checks. A second consumer encodes four decisions in its exit status. The script checks both executables against their Rattle verdicts. A negative control must fail to prove that an empty policy permits a TCP packet. Its expected diagnostic is in `.work/negative.log`. A [false index claim](../scripts/reject_index.rt) must fail when it treats the first match in a suffix as rule zero. A [borrow check](../scripts/reject_mutation.rt) must fail specifically at the assignment to a borrowed rule before the next prepared lookup. See `.work/negative_mutation.log`.

The [certificate tests](../control/certificate_test.go) exercise all three protocols, all 33 IPv4 prefix lengths and all three violations. The checker must reject a missing split, a forged rule index and a proof paired with different submitted inputs. [TestIndependentBinding](../control/analysis_test.go) checks the failure location after substituting a wider destination.

Network tests in both `--go` and `--netns` require util-linux, iproute2 (including `ss`), ping, nftables with JSON batch support and unprivileged user and network namespaces. Run the default suite first to prepare the [wire probe](../wire/src/main.rt) for `--go`. Its indexed decisions are compared with actual UDP delivery and rule counters. [TestTraffic](../control/traffic_test.go) separately exercises TCP, UDP and ICMP. The [namespace guard](../control/kernel_test.go) checks for a different network namespace, unconfigured interfaces, empty route tables and an empty firewall before changes. No host firewall privileges are required.

Both `--go` and `--netns` require the [virtual power-cut test](backend.md#recovery-tests). On x86-64 Linux provide `qemu-system-x86_64` with firmware and TCG on PATH or set `ACL_QEMU` to its trusted absolute path. The [image helper](../scripts/recovery-image.sh) uses the readable running kernel at `/boot/vmlinuz-$(uname -r)`, matching modules (built in, uncompressed or xz), modprobe, static or dynamic BusyBox with mount and insmod, readelf, ldd, cpio, gzip, xz and mke2fs. The guest uses 512 MiB of RAM and a private 64 MiB raw file on a filesystem supporting direct I/O. It needs no KVM access. The helper calls `ldd` only for ELF programs with a runtime interpreter. To repeat with another BusyBox, prepend a directory containing just that executable to PATH and run `(cd control && CGO_ENABLED=0 go test -count=1 -v -run '^TestRecoveryConsumer$' .)` with `ACL_QEMU` set. Require all five interruption points for both writer and guest, including the two before directory sync.

The default and `--netns` modes build an [external Rattle consumer](library.md) against the standalone source set and run the offline proof tests. The `--go` mode reuses the prepared probe and checks a temporary log against the full manifest. It leaves the existing network log and receipt untouched. The `./scripts/verify.sh --netns` command also requires Git history for both [archive checks](../control/archive_test.go) and runs [Go vet, live verification and rollback tests](linux.md#reproduce-the-go-and-rollback-tests). A skipped integration test prevents publication of the completion marker.

The extended kernel fixtures need veth, IPIP, IPv6, conntrack and NAT support in disposable namespaces. They include a router and two endpoints, route withdrawals and the [single-use backend matrix](backend.md). These requirements apply to the test environment only.

The [0.0.19 integration checks](profile-measure.md#limits-and-evidence) require 473 named results, including 175 top-level tests, in the full Go log. [The log checker](../scripts/check-results.sh) derives the owning package from the test sources and requires exactly one host `=== RUN` for each named result followed by its `--- PASS` at the expected depth before that package's summary. In the serial log a parent starts before its children, and its result precedes their indented results. No descendant may start after the top-level result. Moving to a sibling closes the previous branch, even if the start and result sequences still agree. Required host results must follow the observed start order, including siblings. The checker rejects unlisted host starts and results, reversed order, duplicates and missing host lines even if a guest printed the same name. Portable CI exercises the parser and the `--go` entry point on synthetic logs, including a successful package summary with the entire guest subtree missing. Only the full suite exercises the namespace and guest fixtures.

Use a trusted, single-writer checkout. The suite checks fixed output paths and lock files for links, special files and unexpected owners before use. A rejected workspace entry stops the suite with exit 73. Verification requires a fresh successful result for the intended inputs.

## Assurance boundary

The library uses total contracts, a recursive ordered specification and loop invariants for validation and classification. The implementation widens IPv4 values before shifting. The specification compares mathematical block numbers. The port predicate is checked against closed interval membership. The classifier contract covers the decision and winning index. Audit correctness is relative to the normalized input and supplied operator sets.

The [Core 0.0.4 archive](library.md#install-version-004) contains the mixed classifier, mixed measurement and IPv4 certificate models, specifications and proofs. The evidence relies on the pinned compiler, proof checker, model and platform assumptions. The [Linux checks](linux.md) compare generated tables with the ACL and test TCP, UDP and ICMP in isolation. The [backend proof](backend.md#what-is-proved) covers a specific normalized input chain. Parsing, generation of raw JSON, execution by the kernel, host integration and deployment remain outside the proof. See the [v0.0.2 evidence review](review-v0.0.2.md) for the scope of each claim.

## License

[Apache License 2.0](../LICENSE)
