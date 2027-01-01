<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/qedran-dark.svg">
  <img src="assets/qedran-light.svg" width="360" alt="QEDRAN — Quod Erat Demonstrandum.">
</picture>

# Qedran ACL Engine

**Check a firewall change before applying it.** Qedran ACL Engine compares ordered IPv4 policies, finds newly permitted traffic and checks the candidate against constraints controlled by the operator. The Go API and CLI use the existing policy core and AnTT for checked decisions and counterexamples.

[Qedran](https://github.com/glebvmx/rattler) · **Designed for AI. Verified by mathematics.**

AnTT checks the specified IPv4 policy model under its stated assumptions. It does not establish correctness of the entire compiler, the host firewall or a live deployment. The GitHub repository is moving to `acl-engine`. Published archives, imports and commands keep their original names.

[Try the CLI](#try-the-example) · [Go API](docs/go.md#one-snapshot-for-two-checks) · [Policy core](#use-the-library) · [Proofs](docs/verification.md) · [Linux integration](docs/linux.md) · [Latest release](https://github.com/glebvmx/rattle-acl-engine/releases/latest) · [Roadmap](ROADMAP.md)

See the [standards matrix](docs/RFC.md) and [ACL audit](docs/rfc-audit.md) for the dual-stack proof scope, input differences and Linux limits.

![HTTPS policy change with 256 proposed destinations. Only 192.0.2.10 is authorized. The other 255 addresses violate the policy.](docs/https.svg)

An operator authorizes HTTPS from `198.51.100.0/24` to **one server**. The candidate opens the entire destination subnet. A connection test to the intended server succeeds in both cases. The engine finds a packet that exposes the difference.

| Task | Entry point | Result |
| --- | --- | --- |
| See which flows change | [`acl diff`](docs/go.md#commands) | Diagnostic counts and witnesses |
| Count changed and violating packets | [`acl measure`](docs/go.md#checked-volumes) | Eight AnTT-checked IPv4 sums including the union of violations |
| Count by interface pair | [`acl profile-measure`](docs/profile-measure.md) | Eight checked counts per pair for each of IPv4 and IPv6 |
| Reproduce a decision or measurement | [`acl recheck`](docs/go.md#recheck-a-report) | Fresh verification and full report comparison |
| Check the whole modeled policy | [`acl verify`](#check-the-proof) | PASS, FAIL with a witness, or UNKNOWN |
| Compare and prove the same snapshot from Go | [`control.NewEngine`](control/engine.go) | Independent checks over one capture |
| Check tracked IPv4 traffic through NAT and routing | [`acl forwarding`](docs/forwarding.md) | Both directions at the FORWARD hook with explicit reply paths |
| Check a complete live table | [`acl backend`](docs/backend.md) | Evidence for the limited IPv4 input profile |
| Classify a single packet | [`rattle_net_acl`](docs/library.md#api) | Action, validity and first matching index |

## Try the example

Use Go 1.22 or newer on Linux from a repository checkout. The [Go command](docs/go.md) and engine use the standard library. The diagnostic command needs only the compiled Go executable.

The **Engine 0.0.19** development checkout uses **rattle_net_acl 0.0.4**. The [profile measurement guide](docs/profile-measure.md) covers the CLI, Go API and evidence. Upgrade the CLI and proof sources together, use the [pinned compiler](docs/verification.md#verify-locally), regenerate reports from the original files and refresh live approvals. See the [0.0.18 verification scope](docs/core-v0.0.3.md) and the [0.0.18 release](https://github.com/glebvmx/rattle-acl-engine/releases/tag/v0.0.18).

```sh
mkdir -p .work
(cd control && go build -trimpath -o ../.work/acl ./cmd/acl)
.work/acl version
.work/acl help
.work/acl diff examples/current.json examples/candidate.json examples/operator.json
```

The example intentionally exits with code **1**. Here is the first violating packet from the JSON report.

| Source | Destination | Previous | Candidate | Violation |
| --- | --- | --- | --- | --- |
| `198.51.100.0:0` | `192.0.2.0:443` TCP | Implicit deny | Permit, rule 0 | Unauthorized expansion |

Replace [candidate.json](examples/candidate.json) with [approved.json](examples/approved.json) to restrict the rule to `192.0.2.10/32`. Insert `-budget 40` immediately after `diff` to see what happens when the comparison runs out of work units.

## Check the proof

A completed `diff` describes changes and cannot authorize a transaction. For machine-checked results, set up the [pinned toolchain](docs/verification.md#verify-locally) and run the following commands.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
.work/acl verify examples/current.json examples/approved.json examples/operator.json
.work/acl verify examples/current.json examples/candidate.json examples/operator.json
```

| Result | Exit | Evidence for this example |
| --- | --- | --- |
| **PASS** | 0 | [Every modeled packet satisfies the invariants](checks/proofs/Certificate.antt) · [Input binding](checks/proofs/Binding.antt) |
| **FAIL** | 1 | [A specific packet violates the policy](checks/proofs/Counterexample.antt) · [Input binding](checks/proofs/CounterexampleBinding.antt) |
| **UNKNOWN** | 2 | Invalid input, exhausted budget or an incomplete check. Block the change. |

Treat a missing report or unexpected exit as inconclusive. A PASS applies only to the checked inputs. Keep the [operator policy](examples/operator.json) under separate control from the agent proposing the change.

## Do two rulesets allow the same traffic?

Split the authorized source subnet into [two halves](examples/split.json) and check the result with the same toolchain.

```sh
.work/acl equivalent examples/approved.json examples/split.json
```

Expect **EQUIVALENT**. Both lists permit exactly the same packets, even though some winning rule indices change. A different permit set yields **DIFFERENT** with a checked witness. See [access equivalence](docs/verification.md#check-access-equivalence) for the proof and limits.

## Which rules can ever win?

Run `.work/acl shadow examples/shadow.json 2` to check one rule. Here rule 2 is fully shadowed. The checker proves that removing it preserves access and leaves the ACL unchanged on disk. [Inspect a partial shadow and the effect on rule numbers](docs/verification.md#check-one-rule-for-shadowing).

Run [`.work/acl shadows examples/shadow.json`](docs/go.md#check-every-rule) for all four rules. Each position has a checked result. The list is withheld if the shared budget runs out.

## What is checked?

For each ACL, its allowed set consists of the packets that its first matching rule permits. Unmatched packets are denied. The operator supplies three independent ACLs.

| Invariant | Requirement |
| --- | --- |
| No unauthorized expansion | Newly permitted packets must be inside `exceptions`. Leave it empty to allow tightening only. |
| Management access | Every packet permitted by `management` must remain permitted. |
| Isolation | No packet permitted by `forbidden` may pass, even under an exception. |

The [classifier](src/lib.rt) validates the full rule list and returns the decision and winning index without allocating memory. For repeated lookups, [prepare the rules once](docs/verification.md#api) and reuse the immutable view. An optional [protocol and destination index](docs/verification.md#indexed-lookups) skips rules while preserving original rule numbers. The [coverage proof](specs/Coverage.antt) checks that a proposed partition covers all normalized packets and that one representative is sufficient in each leaf. The [input proof](checks/proofs/Input.antt) checks the decoded fields and rule order against the numeric ACLs.

## Control-plane integration

The [versioned nftables backend](docs/backend.md) verifies an entire running snapshot and issues a single-use local approval for the supported IPv4 input profile. The backend, Linux fixtures and Go adapter are separate from the library target.

The [recovery tests](docs/backend.md#recovery-tests) drive the public Go API through an interrupted write, a failed TCP return path and a virtual power cut. The full run uses disposable namespaces and a private guest disk.

The [Go engine](control/verify.go) generates its own certificate and binding, then invokes the pinned AnTT checker. Its [tests](docs/go.md#verification) exercise the entire path through kernel readback and rollback. It checks proof files at verification time and rechecks the three input files and batch digest at handoff. An unchanged input can return the same batch more than once. This path has no live ruleset or generation check. See the [Linux and rollback guide](docs/linux.md) for the caller's responsibilities.

## Scope and limits

| Offline check | Scope |
| --- | --- |
| [Dual-stack policies](docs/profile.md) | IPv4, IPv6, interface names, zones and direction |
| [Hook execution](docs/execution.md) | First-match compilation for a dual-stack ACL and individual multi-chain traces |
| [Connection tracking](docs/tracking.md) | New and existing flows across a policy change |
| [NAT bindings](docs/translation.md) | Per-target DNAT outputs and asymmetric reply paths |
| [Route selection](docs/routing.md) | Local delivery, alternate tunnels and forbidden WAN fallback |

These tools have separate formats and limits. The following limits apply to the IPv4 adapter.

- **Model** — stateless IPv4, TCP, UDP and ICMP. Includes CIDRs from `/0` to `/32` and inclusive TCP/UDP port ranges. ICMP type and code, IPv6, fragments, NAT, routing, connection tracking and interface identity are outside the model.
- **Proof budget** — up to 1,024 rules per ACL and 2,112 rules across all five, with at most 2,048 leaves in a positive certificate and a 90-second proof-check timeout. The work budget may run out first. See the [128/131-rule example and scaling measurements](docs/scaling.md).
- **Trust boundary** — raw JSON parsing and field projection remain trusted. The bulk scan in `diff` remains diagnostic. Use `measure` for checked counts, `shadow` for one rule or `shadows` for every rule. The [nftables subset](docs/linux.md) has independent translation checks and isolated UDP, TCP and ICMP tests. The kernel and translation layer remain outside the formal proof.

See the [verification guide](docs/verification.md) for the packet model, API, input format, proof construction and local tests.

## Use the library

**Core 0.0.4** checks exact IPv4 and IPv6 header counts for a fixed context, preserves original winner positions and retains the IPv4 coverage and shadow proofs. The [public target](BUILD.bazel) depends only on [Rattle](https://github.com/anthropics/rattle). The CLI and live transaction profile retain their IPv4 limits.

[Core archive](dist/rattle_net_acl-0.0.4.tar.gz) · [SHA-256](dist/rattle_net_acl-0.0.4.tar.gz.sha256) · [Bazel installation](docs/library.md#install-version-004) · [15 criteria](docs/core-roadmap-v0.0.4.md) · [Measurement proofs and examples](docs/core-v0.0.4.md)

For local development, set up the [pinned toolchain](docs/verification.md#verify-locally) and run `./scripts/verify.sh --local`. This checks a separate client using [local overrides](docs/library.md#use-a-local-checkout) for Rattle and the ACL checkout. It needs no registry entry or release download.

The smallest lookup uses an empty policy. This normalized UDP packet receives a valid implicit deny with no winning rule.

```rust
use rattle_net_acl::{classify, Packet, UDP};

fn main() -> u8
    ensures { result ≡ 0 }
{
    let p = Packet { src: 0xc6336401, dst: 0xc000020a, protocol: UDP, sport: 1234, dport: 53 };
    let d = classify(&p, &[]);
    if d.valid && !d.permit && d.index.is_none() { 0 } else { 1 }
}
```

Use the [consumer build instructions](docs/library.md#build-the-consumer) with this source for exit 0 or with the [full example](wire/src/main.rt) for exit 70. Both use only Rattle and the public library target.

## Evidence and project information

**Implementation checklists** · [Core 0.0.4](docs/core-roadmap-v0.0.4.md) · [Engine 0.0.19](docs/roadmap-v0.0.19.md)

**Planned audit follow-up** · [Core 0.0.5](docs/core-roadmap-v0.0.5.md) · [Engine 0.0.20](docs/roadmap-v0.0.20.md)

[Verification matrix](docs/review-v0.0.2.md#historical-checks) · [Counter and replay review](docs/review-v0.0.3.md) · [Gateway review](docs/review-v0.0.4.md) · [Operator guide](docs/gateway.md) · [Contributing](CONTRIBUTING.md) · [Security reports](SECURITY.md) · [Apache 2.0](LICENSE)
