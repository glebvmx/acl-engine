# Review of rattle_net_acl v0.0.1

[Release](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.1) · [Reviewed tree](https://github.com/glebvmx/rattle-acl-engine/tree/1de88aafa9a470b72d37303895e0393ba09cc633) · [Plan for v0.0.2](roadmap-v0.0.2.md)

The typed IPv4 classifier met the original decision criteria in this review. The highest priority for the next patch is to make the domain of the public AnTT model explicit. The second priority is to exercise the complete decision and audit results through the installed library.

## Findings

### R1. The standalone model accepts values wider than the API

The [AnTT records and validators](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/specs/Lib.antt#L18-L57) use natural numbers. The transport cases check protocol and interval ordering but assume address and port widths. A direct proof consumer can therefore obtain a valid permit outside IPv4.

These closed goals passed the checker in a disposable proof module against the tag. Replacing the `packet_ok p ≡ true` goal with `packet_ok p ≡ false` failed with `Path Bool true false`.

```text
from Rattle.rattle_net_acl.specs use Packet, Rule, packet_ok, rule_ok, classify, start, same_block
from std.Bool use true, false
from std.List use [], ◌∷◌
from std.Path use refl, ◌≡◌
abbrev p : Packet
p = record { src = 4294967296; dst = 0; protocol = 6; sport = 65536; dport = 0 }
abbrev r : Rule
r = record { src = 4294967296; src_prefix = 32; dst = 0; dst_prefix = 0; protocol = 6; sport_lo = 0; sport_hi = 65536; dport_lo = 0; dport_hi = 65535; permit = true }
pub packet : packet_ok p ≡ true
packet = refl
pub rule : rule_ok r ≡ true
rule = refl
pub outside : (classify p (r ∷ [])).permit ≡ true
outside = refl
pub accepted : (classify p (r ∷ [])).valid ≡ true
accepted = refl
```

Impact is confined to how callers interpret the public specification. The [executable records](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/src/lib.rt#L30-L65) use `u32` and `u16`. The repository's [universal coverage theorem](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/checks/proofs/Coverage.antt#L251-L267) explicitly bounds packets, and the input parser separately validates policy fields. This example cannot be constructed through the typed packet API.

### R2. The external consumer loses part of the decision

The [package check](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/scripts/check_library.sh#L12-L70) pins the archive, rejects a modified copy and runs an independent client against both package and checkout. Its [four UDP lookups](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/wire/src/main.rt#L7-L39) produce exit code 70. That encoding distinguishes explicit from implicit deny but discards the numeric winning index. The client never calls `audit_packet` or supplies invalid data. In-tree checks cover more behavior. A packaging regression in these exports could escape the external check.

One useful boundary case is a UDP rule followed by a TCP rule for `0.0.0.0/24`. AnTT reduced `start rules 6 0 33` to 1 and `same_block 0 0 33` to false. The [indexed implementation](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/src/lib.rt#L256-L275) correctly scans from zero on a miss. The stored offset only describes a hit.

### R3. A diagnostic PASS can coincide with an unproved change

The original result below applies to the tag. For the equivalent check on the current checkout, use the [Go command](go.md#commands) and empty operator sets. Expect a diagnostic with no approval status and a checked UNKNOWN.

```sh
d=$(mktemp -d)
printf '[]\n' > "$d/acl"
printf '{"exceptions":[],"management":[],"forbidden":[]}\n' > "$d/operator"
.work/acl diff -budget 27 "$d/acl" "$d/acl" "$d/operator"
.work/acl verify -budget 27 "$d/acl" "$d/acl" "$d/operator" || test "$?" = 2
```

On the tag, [comparison](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/scripts/acl_diff.py#L149-L181) reported `PASS` with three cells and exit 0. [Certification](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/scripts/prove.py#L170-L185) returned `UNKNOWN` with `budget exhausted` and exit 2. These algorithms charge different work. A consumer that uses only the status string can confuse a diagnostic with evidence. The checked path correctly withheld authorization.

### R4. The optional Go and backend approvals have different guarantees

With `examples/current.json`, `approved.json` and `operator.json`, one successful Go `Verify` followed by two [Transaction calls](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/control/verify.go#L233-L247) returned identical 1,100-byte batches without errors. Neither batch was applied. Go checks the three files and the batch digest. The caller owns serialization and live state.

The [backend approval](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/scripts/backend.py#L139-L175) also binds the complete running listing, generation and verification components. It consumes the grant on the first attempt. The [documented separation](backend.md#from-evidence-to-a-single-transaction) matters when integrating an automated writer. The Go API alone does not enforce this stronger contract.

### R5. Ordinary traffic can invalidate an approval

In a disposable network namespace, install one loopback UDP permit from port 43000 to 42000. With identical current and proposed rules, empty constraints and generation 41, `backend.verify` returned `PASS`. Deliver one datagram, read the complete ruleset again and consume the approval with the same generation.

The packet counts changed from `[0,0,0]` to `[0,1,0]`. All other fields outside the counters and both decoded policies agreed. Consumption returned `stale approval`. This is the [specified byte comparison](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/scripts/backend.py#L139-L144). It fails closed and can prevent progress on busy interfaces. Omitting the live reread would lose the protection against real rule changes.

## Comparison with the original plan

The 42 checked items in the [milestone history](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/ROADMAP.md) describe repository work. The source package has a narrower distribution boundary.

| Original goal | Evidence in v0.0.1 | Remaining boundary |
| --- | --- | --- |
| v0.1 · IPv4 and ports | [Contracts](../src/lib.rt) for /0 through /32 and inclusive ranges, TCP, UDP and normalized ICMP | Make the width assumptions explicit for direct AnTT callers (R1). |
| v0.2 · Ordered decisions | Whole-list validation, first match, explicit winner or implicit deny. [Loop invariants](../proofs/Invariants.antt), total functions and borrowed slices support bounds and termination. Equal inputs reduce to the same decision. | No heap operations in the lookup source. Compiler, hardware and process memory behavior remain trusted. |
| v0.3 · Packet sets | [Set laws](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/PacketSets.antt) and [split coverage](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Coverage.antt) support finite partitions. | Whole-space certification requires the repository tools. |
| v0.4 · Semantic diff | Checked access equivalence in both directions and [single-rule shadow certificates](https://github.com/glebvmx/rattle-acl-engine/blob/adb5b9baf3ab8b562f5d2a76919bbd709c4f9dd5/scripts/shadow.py). | Bulk counts are diagnostic. Removing a fully shadowed rule can renumber later winners. No automatic batch rewrite. |
| v0.5 · Invariants and witnesses | [Packet audit](../src/lib.rt) checks new permits outside exceptions, loss of management and forbidden access. Empty exceptions enforce strict non-expansion. [Certificates](../checks/proofs/Certificate.antt) and [counterexamples](../checks/proofs/Counterexample.antt) cover normalized policies. | One clean packet cannot authorize a change. Check validity first. Failures and incomplete verification block application (R2, R3). |
| v0.6 · Optimization | [Indexed equivalence](../proofs/Indexed.antt) preserves validity, verdict and original index. | The speedup depends on the selected prefix and traffic. Test both hits and fallback through the installed module (R2). |
| v0.7 · Control plane | [Go adapter](linux.md#go-control-plane), [composed IPv4 input proof](../checks/proofs/Backend.antt) and isolated readback and rollback tests. | R4 and R5 remain integration work. Operator authority, atomic application, reconciliation and any agent retry loop belong to the consuming application. |

The extended profiles for [dual stack](profile.md), [hooks](execution.md), [tracking](tracking.md), [translation](translation.md) and [routing](routing.md) have separate assumptions. Their results do not grant permission to apply an arbitrary Linux ruleset. The IPv4 backend excludes unsupported scenarios and uses a fragment guard. The decoder, kernel and actual deployment remain outside the proof.

## Evidence and scope

- The [standalone archive](https://github.com/glebvmx/rattle-acl-engine/blob/v0.0.1/dist/rattle_net_acl-0.0.1.tar.gz) matched SHA-256 `fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431`. Its eight files match the [package source](https://github.com/glebvmx/rattle-acl-engine/commit/bffc0ee6dc6ca6620b93f4eabcf16099140f09e2). Rattle is the only module dependency.
- The tag's recorded [full suite](../scripts/verify.sh) covered compiler and proof checks, negative cases, both consumers, 67 Python tests, Go vet, eight Go tests and isolated Linux tests. The review added the probes described above.
- Separately, all 12 encode, install and readback combinations succeeded for TCP, UDP and ICMP at /0, /1, /24 and /32 in isolation. These exercise kernel representation. The live counter probe used UDP only. No production firewall was touched.
