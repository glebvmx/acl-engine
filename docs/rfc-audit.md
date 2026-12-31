# ACL audit of Core 0.0.4 and Engine 0.0.19

[30 checks](RFC.md) · [Proposed work](../ROADMAP.md#audit-follow-up) · [Reproduction](#reproduce-the-audit)

**Result.** Within the declared ACL profiles the review found no confirmed false permit, unsafe live approval or incorrect theorem result. Two spellings of IPv4 input produce different acceptance decisions. The most important missing Linux evidence concerns what reaches the IPv4 fragment guard. Keep deployment limited to the [existing IPv4 contract](linux.md). The audit covers [integration commit c0264ac](https://github.com/glebvmx/rattle-acl-engine/commit/c0264ac4bff1b90874b36bd8f0fd4058104a0790). It makes no production observation or release decision.

P0 denotes a false permit or unsafe live authorization. P1 denotes incorrect modeled semantics or invalid proof acceptance. P2 covers interoperability and missing evidence. P3 covers documentation. These priorities apply to the stated profile. They do not rate the safety of an arbitrary firewall.

| Priority | Matrix | Finding | Disposition |
| --- | --- | --- | --- |
| P2 | E01, E02 | Prefix width and negative zero differ between two measurement inputs. | Document a portable spelling now. Keep regression cases for each dialect. |
| P2 | E10, E11 | Existing Linux observations do not distinguish pre-hook reassembly from visible fragment rejection on raw inputs. | Add an isolated kernel fixture before extending the claim. |
| P2 | C04, C05 | The joint mapped-address and exhaustive protocol probes passed outside the required suite. | Promote both into regression coverage. |
| P2 | E13 | [TestModelPreflight](../control/audit_test.go) derives its module set from the [production dependency list](../control/models.go). An omission could also narrow this test. | Independently enumerate the eight [documented pins](profile-measure.md#report-contract) and mutate each. No missing pin was observed. |
| P3 | C13, E03 | The [previous guide](https://github.com/glebvmx/rattle-acl-engine/blob/c0264ac4bff1b90874b36bd8f0fd4058104a0790/docs/verification.md#L245-L259) described classification as IPv4-only and omitted the ordered profile proof. | [Corrected in the guide](verification.md#dual-stack-reference-domain). The live restriction stays in force. |

## Input differences

Use `[]` as current and `{"exceptions":[],"management":[],"forbidden":[]}` as operator. Add `"interfaces":{}` to the operator for `profile-measure`. Start with this candidate.

```json
[{"action":"permit","protocol":"udp","src":"192.0.2.1/32","dst":"198.51.100.1/32","sport":[0,65535],"dport":[0,65535]}]
```

Change only the source prefix length or the first source port. These are observed results from the two Go measurement paths, including checking generated profile proofs on successful generation. Acceptance means a measurement completed. The new permit still violates the empty exception set.

| Source suffix | First port | IPv4 `Engine.Measure` | `profile-measure` generation and check |
| --- | --- | --- | --- |
| /32 | 0 | accepted | accepted |
| /032 | 0 | invalid IPv4 CIDR | accepted as /32 |
| /08 | 0 | accepted as /8 | accepted as /8 |
| /32 | -0 | invalid port interval | accepted as 0 |
| /32 | 65536 | invalid port interval | integer out of range |

The portable expectation is agreement for the baseline, masking for /8 and refusal of overflow. For interoperability, write decimal lengths without padding and unsigned integer tokens for ports. For example, use `192.0.0.0/8` for the masked /08 prefix and `0` for the low endpoint. Preserve the original bytes when rechecking a report.

* [IPv4 block and ports](../control/policy.go) limit lengths to two digits and decode ports into unsigned 16-bit values. [Input.antt](../checks/proofs/Input.antt#L70-L86) independently bounds the suffix to two characters. Any widening needs review of the [batch path](../control/batch.go) and that proof.
* [Profile prefix](../control/network.go) allows up to three decimal digits within the family width. [Profile integer](../control/models.go) converts the number to a signed integer before range checking. The JSON token `-0` is valid under [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259.html#section-6) and [erratum 7600](https://www.rfc-editor.org/errata/eid7600). A CIDR suffix is part of a string. Neither observation establishes an RFC violation or a bypass of the live parser.

## Protocols and mapped addresses

Expanding the [pinned registry](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/iana/protocol-numbers.csv) gave each value from 0 through 255 once. The ACL selects TCP 6 and UDP 17 for both families, ICMP 1 for IPv4 and IPv6-ICMP 58 for IPv6. This yields six accepted and 506 unsupported family and protocol pairs.

* Rattle evaluated `valid_header` and `valid_predicate` for all 512 pairs using zero addresses, zero packet ports, /0 rules and full intervals. All agreed with the selection above. Setting the fragment flag rejected all 512 headers. The generated consumer exited 0, matched its verdict bytes, emitted a theorem and had no nonempty verdict axiom file.
* Go checked the same set through `protocolsFor` and `stackNumbers`. External policy input uses protocol names. This comparison exercises the tables, without claiming a numeric JSON decoder.
* With both addresses `::ffff:192.0.2.1` (281473902969345), UDP 0 → 65535, IPv4 /0 deny first and an IPv6 destination /128 permit second, the expected winner is index 1. Go preserved family 6 through conversion and round trip. Both the Go profile lookup and Rattle classifier returned permit at 1.

The reference [rattler-ip unmap](https://github.com/glebvmx/rattler-ip/blob/668c888c9088879b59e4c150b8b2f3275c170ca3/src/lib.rt#L38) is explicit. Its [packet walk](https://github.com/glebvmx/rattler-ip/blob/668c888c9088879b59e4c150b8b2f3275c170ca3/packet/src/lib.rt#L230) and [upper-layer size check](https://github.com/glebvmx/rattler-ip/blob/668c888c9088879b59e4c150b8b2f3275c170ca3/datagram/src/lib.rt#L76) illustrate work a wire adapter must do. These are read-only references. ACL does not inherit their guarantees.

## Linux observation limit

[expectedBatch](../control/batch.go#L44-L46) drops a nonzero `ip frag-off & 0x3fff` before transport tests. The mask includes MF and the offset and excludes DF. [Backend.frame](../checks/proofs/Backend.antt#L17-L19) constructs an unfragmented IPv4 input. Its [event theorem](../checks/proofs/Backend.antt#L31-L54) uses event zero for fallthrough and i+1 for an explicit match. In the rendered counter array position zero belongs to the guard and the final position to fallthrough. Reading proof event zero as counter zero would misattribute a default deny.

The isolated traffic runs exercised live exact and counter refresh modes. The network examples covered profile, execution, tracking, TCP tracking, two DNAT choices and reply, IPv4 and IPv6 routing, forwarding and wire observations. These fixtures leave the following question open. Did a fragment arrive at the hook, get discarded earlier or arrive already reassembled?

For a future fixture, record pre-hook input, hook observations, guard and rule counter deltas and delivery separately. DF alone should bypass the guard. Visible MF and nonzero offsets should increment the guard and drop. Record a truncated transport header separately from fragment cases. For a reassembled datagram classify only the header actually presented to the hook. A missing delivery alone cannot answer the question.

## Decision boundaries

* A Core decision with `valid=false` must be discarded. A valid implicit deny has no winning rule.
* An adapter unable to establish family, fragment status, final protocol and complete transport fields cannot submit a supported header. Keep atomic IPv6 fragments outside the ACL domain even when no reassembly is needed.
* A proof command returning UNKNOWN supplies no approval. A checked FAIL supplies a counterexample. A measurement reports counts even when policy violations exist. [Recheck](go.md#recheck-a-report) verifies evidence and cannot install a transaction.
* The [live consumer](gateway.md) owns serialization, generation checks, durable state and rollback. Repeated reads cannot detect a change reversed between reads. Kernel behavior, the external writer and a production deployment sit outside the mathematical claim.

## Source inventory

The [network-specs snapshot](https://github.com/glebvmx/network-specs/tree/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2) supplied the [relationships](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/catalog/relationships.json), [errata index](https://github.com/glebvmx/network-specs/blob/f6e99fe8e9e08a558b3f3fe3c9501f1ebd4ba1d2/errata/index.json), protocol registry and local texts for RFCs 8200 and 9293. The snapshot manifest verified. The registry SHA-256 is `ba37fe0a4e01e45fe172f212ade37b908f4d56bbab0be9a97423bcfb9b8271a9`. The [matrix](RFC.md) links the RFC Editor texts and Linux manual directly. ACL-specific choices come from the project contracts.

The following inventory groups 19 references by subject. Updates are direct incoming edges at that snapshot. Numbers in the third column are verified technical erratum IDs for the first column, from the [RFC Editor data](https://www.rfc-editor.org/errata.json). The review considered effects on the selected fields only.

| RFC | Direct updates | Verified technical errata | Effect on ACL scope |
| --- | --- | --- | --- |
| 791 | 1349, 2474, 6864 | 716, 6356, 8691 | TOS, identification, options and reassembly do not change the address order or MF and offset mask. |
| 4291 | 5952, 6052, 7136, 7346, 7371, 8064 | 3480, 6848 | Address rendering, translation, multicast and identifier generation add no implicit unmapping. |
| 4632, 5952 | none | 2955, 3485 (4632) | Examples and historical addressing do not change high-bit matching. |
| 4007 | 7346, 9844 | none | Scoped zone identifiers remain distinct from ACL interface groups. |
| 8200 | 9673 | [5945](https://www.rfc-editor.org/errata/eid5945) | Fragment offsets and Hop-by-Hop processing matter to the upstream walker. Core receives a flag and final protocol. |
| 6946, 7112, 9673 | none | none | Atomic fragments and extension chains remain adapter obligations. |
| 9293 | none | 8167, 8171 | TCP state and ICMP error handling do not change the two port fields. |
| 768 | 9868 | none | UDP options processing remains outside the header tuple. |
| 792, 4443 | 4884 for both, also 950, 6633, 6918 for 792 | 577 (792) | Message bodies and deprecated types are outside the predicates. |
| 1812 | 2644, 6633 | none | Broadcast and Source Quench behavior are outside route selection. |
| 3022, 4787, 5382, 7857 | 6888 and 7857 for 4787, 7857 for 5382 | [9306](https://www.rfc-editor.org/errata/eid9306) (7857) | Compare explicit mappings and reverse tuple collisions. No external port allocation policy is inferred. |
| 8259 | none | 7383, 7600, 7603 | Number grammar bears on E02. String encoding and ABNF corrections do not make the two application schemas identical. |

Additional verified technical entries for direct updates concern ICMP extension checksums (4884/3), the update relation (2474/3279), legacy redirect handling (1349/4456) and UDP option lengths (9868/8834). None changes the selected protocol numbers or port widths.

## Reproduce the audit

Use the [pinned toolchain](verification.md#verify-locally) in an isolated Linux checkout at the audited commit, with Go 1.24.4, the offline dependency cache and namespace support. Keep the workspace exclusive. Never use a production firewall. The focused rerun used a prepared workspace. On a fresh checkout first run [offline verification](../scripts/verify.sh) with `./scripts/verify.sh` to populate `bazel-bin/wire/wire_probe` for `TestSharedClassifier` and `TestNetworkModels/wire`. Use the namespace prerequisites in the [Linux guide](linux.md). Then run the selection from the repository root.

```bash
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS= GOENV=off
(cd control && go test -p 1 -timeout 25m -count=1 -v \
  -run '^Test(CIDRPrefixGrid|NetworkModels|SplitForwarding|Traffic|HookVisibility|HookMatrix|StrictReadback|ProfileVolumesWinners|ProfileVolumesGuards|ProfileVolumesLimits|MixedCore|AuditFlags|SharedClassifier|RejectBadInput|BackendEvents|ReadbackFence|RecheckLiveCLI|ProfileMeasureCLI|SuiteLocks)$' ./...)
```

All 46 selected [manifest entries](../scripts/required-tests.txt) passed with no skips (19 top-level tests and 27 subtests). The RUN and PASS names matched the selection. Following the [suite counting rule](../scripts/check-results.awk#L48-L50), the total excludes 14 nested `TestKernelChild` runs. The two extra probes below ran separately. The input comparison logs outcomes for inspection against the table. The protocol and winner checks assert the expected results.

The prior [integration CI](https://github.com/glebvmx/rattle-acl-engine/actions/runs/53010126893) and [full qualification procedure](profile-measure.md) provide separate evidence. The retained integration results recorded 409 offline checks and 473 named checks each for `--go` and `--netns`, including five power cuts per run. The audit verified the retained manifests and reused that evidence. It did not repeat full qualification.

| Retained item | SHA-256 |
| --- | --- |
| Core 0.0.4 [archive](../dist/rattle_net_acl-0.0.4.tar.gz) | `4d4875b800f8d975b270fb20889f3802eb85678efed7080eeed56b20c7bd16a7` |
| Integration `.work/full-e2e.sha256` | `f42153615def48dbc0dc33f3643d9dea4a3a60f03cc5ba14bbddf96844aad36a` |
| Generated Rattle probe source | `dec918804bf5050bc1a2320063743050c574bbd2ad43b4cabb73fe498a71fdda` |
| Formatted Go overlay source | `f0862848a6b3266a0ef316e3cde9e31aef47440486c956f2e000eab4ad39b1d5` |

<details>
<summary>Run the temporary Rattle consumer and Go overlay from the repository root</summary>

```bash
set -euo pipefail
mkdir -p .work
(
set -euo pipefail
source scripts/toolchain.sh
p=$(mktemp -d .work/rfc_XXXXXXXX)
mkdir "$p"/{src,proofs}
cp wire/proofs/Lib.antt "$p/proofs/"
sed 's/check_acl/rfc_probe/' checks/BUILD.bazel > "$p/BUILD.bazel"
{
cat <<'RT'
#![total]
use rattle_net_acl::{Header, Predicate, valid_header, valid_predicate, mixed_classify};
fn check(f: u8, n: u8, ok: bool) -> bool {
    let p = Header { family:f, fragment:false, src:0, dst:0, protocol:n, sport:0, dport:0 };
    let frag = Header { family:f, fragment:true, src:0, dst:0, protocol:n, sport:0, dport:0 };
    let r = Predicate { family:f, src:0, src_prefix:0, dst:0, dst_prefix:0,
        protocol:n, sport_lo:0, sport_hi:65535, dport_lo:0, dport_hi:65535, permit:true };
    valid_header(&p) == ok && valid_predicate(&r) == ok && !valid_header(&frag)
}
fn main() -> u8 {
    let ip = 281473902969345u128;
    let p = Header { family:6, fragment:false, src:ip, dst:ip, protocol:17, sport:0, dport:65535 };
    let v4 = Predicate { family:4, src:0, src_prefix:0, dst:0, dst_prefix:0,
        protocol:17, sport_lo:0, sport_hi:65535, dport_lo:0, dport_hi:65535, permit:false };
    let v6 = Predicate { family:6, src:0, src_prefix:0, dst:ip, dst_prefix:128,
        protocol:17, sport_lo:0, sport_hi:65535, dport_lo:0, dport_hi:65535, permit:true };
    let d = mixed_classify(&p, &[v4,v6]);
    if !d.valid || !d.permit { return 2; }
    match d.index { Some(i) => if i != 1 { return 3; }, None => return 4, }
RT
for f in 4 6; do
  for n in {0..255}; do
    case "$f/$n" in 4/1|6/58|*/6|*/17) ok=true;; *) ok=false;; esac
    echo "    if !check($f, $n, $ok) { return 1; }"
  done
done
echo '    0'
echo '}'
} > "$p/src/main.rt"
build "//$p:rfc_probe"
b="bazel-bin/$p/rfc_probe"
test -s "$b.theorem"
cmp "$b" "$b.verdict"
test ! -s "$b.verdict.axioms"
"$b"
echo "PASS $p"
sha256sum "$p/src/main.rt"
)
q=$(mktemp -d "$PWD/.work/rfc_go_XXXXXXXX")
cat > "$q/probe.go" <<'GO'
package control

import (
 "context"
 "fmt"
 "strings"
 "testing"
)

func TestRFCAudit(t *testing.T) {
 ctx:=context.Background()
 for _,f:= range []int{4,6}{
  for n:=0;n<256;n++ {
   supported:=false
   for _,p:=range protocolsFor(f) { if stackNumbers[p]==n {supported=true} }
   if supported!=(n==6||n==17||f==4&&n==1||f==6&&n==58) {t.Fatal(f,n)}
  }
 }
 x:="::ffff:192.0.2.1"
 a:=parseAddr(x)
 if family(a)!=6||addrNumber(a).String()!="281473902969345"||asAddr(6,addrNumber(a))!=a {t.Fatal(a)}
 rule:=func(s,action string) object{
  src:="0.0.0.0/0"
  if strings.Contains(s,":"){src="::/0"}
  return object{"src":src,"dst":s,"action":action,"protocol":"udp","sport":[]int{0,65535},"dport":[]int{0,65535}}
 }
 d:=emptyProfile(t,0)
 d["candidate"]=encodeTest(t,[]object{rule("0.0.0.0/0","deny"),rule(x+"/128","permit")})
 v,views:=networkPolicies(d,false)
 w:=views[0].lookup(v,flow{i:1,f:6,proto:"udp",point:coords{addrNumber(a),addrNumber(a),num(0),num(65535)}})
 if w[1]==nil||w[1].index!=1||!w[1].allow {t.Fatal("mapped winner")}
 t.Log("512 protocol pairs, mapped UDP winner 1")
 for _,tc:=range [][2]string{{"32","0"},{"032","0"},{"08","0"},{"32","-0"},{"32","65536"}} {
  row:=fmt.Sprintf(`[{"action":"permit","protocol":"udp","src":"192.0.2.1/%s","dst":"198.51.100.1/32","sport":[%s,65535],"dport":[0,65535]}]`,tc[0],tc[1])
  e:=Engine{input:sample("[]",row,emptyGuard),budget:DefaultBudget}
  _,e4:=e.Measure(ctx,"..")
  d["candidate"]=[]byte(row)
  p,e6:=generate(ctx,"profile-measure",d,DefaultBudget)
  if e6==nil {_,e6=p.check(ctx,"..",d)}
  t.Logf("/%s sport=%s IPv4=%v profile=%v",tc[0],tc[1],e4,e6)
 }
}
GO
gofmt -w "$q/probe.go"
sha256sum "$q/probe.go"
(
set -euo pipefail
cd control
printf '{"Replace":{"%s/rfc_audit_test.go":"%s/probe.go"}}\n' "$PWD" "$q" > "$q/overlay.json"
go test -count=1 -overlay="$q/overlay.json" -run '^TestRFCAudit$' -v .
)
```

</details>
