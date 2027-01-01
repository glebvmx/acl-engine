# Rattle ACL Engine for Go

The [engine and CLI](../control/engine.go) use the Go standard library. The [Rattle core](library.md) can be installed independently and has no Go dependency.

## One snapshot for two checks

The GitHub repository name and the Go module path are separate. Keep the published import path and the receipt schema strings when updating repository links.

Import `github.com/glebvmx/rattle-acl-engine/control` from the [Go module](../control/go.mod). The following function takes paths supplied by the caller. Use the repository root as `root` and protect the operator file separately from the candidate.

```go
package example

import (
    "context"

    "github.com/glebvmx/rattle-acl-engine/control"
)

func Check(ctx context.Context, root string, files control.Files) (control.Diff, control.Approval, error) {
    engine, err := control.NewEngine(ctx, files, control.DefaultBudget)
    if err != nil {
        return control.Diff{}, control.Approval{}, err
    }
    diff, err := engine.Compare(ctx)
    if err != nil {
        return control.Diff{}, control.Approval{}, err
    }
    approval, err := engine.Verify(ctx, root)
    return diff, approval, err
}
```

Keep all three files stable while `NewEngine` reads them. It opens them sequentially and retains their bytes. The caller supplies a consistent revision. Construction can succeed with malformed policy data because parsing occurs during the checks. Each call gets the configured work budget. A zero-value engine rejects every operation.

`Compare` runs without a toolchain. [`Measure`](#checked-volumes) checks the aggregate arithmetic with AnTT. `Verify` checks a fresh certificate and input binding independently of the diagnostic result. It can run on its own. If the files change later, the engine continues to describe the original snapshot. Create a new engine for the new revision. Two separate CLI invocations each capture their own inputs.

Stop on any error, even if a diagnostic is available. For a checked rejection, inspect `*control.Rejection` using `errors.As`. Under an exclusive writer lock, `approval.Transaction(files)` rechecks the three current digests before returning a batch. A stale snapshot cannot issue a batch against changed inputs. For a complete running table and single-use handoff use [live verification](backend.md). The engine never installs rules.

## Commands

Run `acl help` for a command summary. `acl version` prints a JSON object with the engine and core versions. These informational requests exit zero and contain no approval. The command examples below use a local executable.

Use Linux and Go 1.22 or later. Run the examples at the root of a trusted checkout. Build the command once and reuse that binary.

```sh
mkdir -p .work
(cd control && go build -trimpath -o ../.work/acl ./cmd/acl)
.work/acl diff examples/current.json examples/candidate.json examples/operator.json
```

The first example deliberately exits 1. The diagnostic result has `kind: diagnostic` and no approval status. For proofs, set up the [pinned Rattle toolchain](verification.md#verify-locally) and a populated offline Bazel cache.

```sh
export RATTLE_ROOT=/path/to/rattle/rattle
.work/acl verify examples/current.json examples/approved.json examples/operator.json
.work/acl equivalent examples/approved.json examples/split.json
.work/acl verify -budget 1 examples/current.json examples/approved.json examples/operator.json
```

The last command intentionally returns UNKNOWN. Place flags before the input paths. The default work budget is 1,000,000 units and the maximum is 10,000,000. Use `-root DIR` to select the trusted proof checkout. Input paths are resolved in the caller's working directory.

| Command | Exit 0 | Exit 1 | Exit 2 |
| --- | --- | --- | --- |
| `diff` | Diagnostic completed with no invariant violation | Diagnostic found a violation | Inconclusive |
| [`profile-measure`](profile-measure.md) | Checked counts per interface pair and family | Unused | UNKNOWN |
| `measure` | Five change and violation counts plus three impact counts | Unused | UNKNOWN |
| `recheck` | Reproduced PASS, MATCH, EQUIVALENT or a shadow status | Reproduced FAIL or DIFFERENT | UNKNOWN or report mismatch |
| `verify` | PASS with a checked v2 receipt | FAIL with a v2 report and checked witness | UNKNOWN |
| `equivalent` | EQUIVALENT | DIFFERENT with a checked witness | UNKNOWN |
| `shadow` | NONE, PARTIAL or FULL | Unused | UNKNOWN |
| `shadows` | Complete list of checked positions | Unused | UNKNOWN |
| `remove` | EQUIVALENT with survivor map | DIFFERENT with a checked witness | UNKNOWN |

A successful call to `Engine.Verify`, `control.Verify` or `control.VerifyWithBudget` produces a `control.Approval`. Never authorize from a diagnostic exit code, a missing report or JSON supplied by an agent. The checking commands and `version` write JSON to stdout. The `help` command prints plain text. No command applies a change. The [handoff contract](linux.md#go-control-plane) requires an external writer lock and reconciliation with the live configuration.

## IPv4 verification

1. The [reader](../control/verify.go) snapshots three regular files, each at most 1 MiB. The [strict parser](../control/policy.go) rejects duplicate keys, unknown fields and invalid suffixes. ICMP cannot carry port fields. Only the [stateless IPv4 domain](verification.md#packet-model) is supported.
2. [Compare](../control/diff.go) streams disjoint cells. It counts volume with arbitrary precision, reports full and partial shadowing, and replays selected witnesses against both original lists and all constraints. A failed scan discards partial results. These counts and bulk labels are diagnostic.
3. The [proposal](../control/partition.go) searches for counterexamples before building at most 2,048 positive leaves. For equivalence the exceptions and forbidden lists are empty and the required set is the entire current policy. A partial tree cannot certify a change.
4. The [generator](../control/terms.go) emits the normalized numeric certificate and independently decodes the original snapshots for an AnTT input binding. The [checker](../control/checker.go) takes the shared workspace lock, creates a fresh target, invokes the pinned toolchain, checks the inputs again, requires theorem and typing outputs and stores both checked documents by SHA-256. The build client has a 90-second timeout.
5. On PASS the [numeric renderer](../control/render.go) and the [raw candidate projection](../control/batch.go) must produce identical nftables transaction bytes. Only then can the caller obtain an approval. The optional [generation-bound backend](backend.md) has a different contract. The Go approval can be reused while all three file digests match.

AnTT checks the modeled claims and their input bindings. The host, parser, projection into proof syntax, compiler, checker, nftables translation and kernel remain trusted or tested components. The verifier still uses Bash, Bazel and Rattle. There is no embedded proof checker in the Go executable.

### Verification reports

`acl verify` sets `schema` to `rattle-acl-engine/v2` for both PASS and FAIL. In Go, use `approval.ReceiptV2()` for PASS and `Rejection.Report` for a checked rejection with code 1. Both identify the inputs and checked proof files.

| Fields | SHA-256 covers |
| --- | --- |
| `input_sha256` | Original file bytes under `current`, `candidate` and `operator` |
| `spec_sha256` | Exact bytes of the shared [core specification](../specs/Lib.antt) |
| `coverage_sha256`, `input_model_sha256`, `packet_sets_sha256` | `Coverage.antt`, `Input.antt` and `PacketSets.antt`, respectively |
| `certificate_sha256`, `binding_sha256` | Generated certificate and input binding |

PASS also includes the base64-encoded `ruleset` and `ruleset_sha256` over its decoded bytes. FAIL includes `violations` and the two proof paths. A change to any model digest alone makes [recheck](#recheck-a-report) return UNKNOWN.

**Migration to the 0.0.19 development checkout.** Install the matching checkout and CLI together. Core 0.0.4 supplies Coverage, PacketSets, Shadow, Measure and Mixed under `specs/`. The existing `measure` command still counts IPv4 headers. Use [`profile-measure`](profile-measure.md) for the new `dual-stack-volumes/v1` report or the [Core client](core-v0.0.4.md) for independent mixed certificates. Recreate reports from their original inputs and refresh live approvals because source and model digests changed. Existing report schemas and the live IPv4 transaction boundary stay the same. The [mixed Core API](library.md#mixed-policies) can be used independently.

**Migration to 0.0.17.** `diff` and `Engine.Compare` count the cells actually visited. The [prefix search](review-v0.0.17.md) can lower `cells` or let a previously inconclusive comparison finish. Compare the volumes, witnesses and shadow labels when checking equivalent results across versions. The search applies independently to all five ACLs and validates even the unreachable rules. Upgrade the CLI and checkout together and refresh live approvals because the engine and comparison source digests changed.

**Migration to 0.0.16.** Upgrade the CLI and checkout together. Regenerate reports from the original inputs, including the route and forwarding bindings. Obtain new live approvals. Hold the writer lock through verification, consumption, submission and readback. A second counter refresh during [consumption](backend.md#from-evidence-to-a-single-transaction) invalidates the grant.

**Migration to 0.0.15.** Upgrade the CLI and checkout together. Regenerate shadow, execution and backend reports from their original inputs. Request fresh live approvals. Keep all four [live files](backend.md#check-a-snapshot) stable throughout verification. Both full test modes now require the [guest prerequisites](verification.md#verify-locally).

**Migration to 0.0.14.** Upgrade the CLI and checkout together. Regenerate shadow and network reports from the original inputs, including direct ACL execution. Regenerate backend reports and obtain new approvals. Keep both [recheck sources](backend.md#check-a-snapshot) with the verifier.

**Migration to 0.0.13.** Regenerate shadow and network reports, including execution, from the original inputs. Refresh backend reports and live approvals. Keep the same physical checkout through consumption and use an absolute checkout path if the working directory may change. See [checkout identity](backend.md#check-a-snapshot).

**Migration to 0.0.12.** Regenerate shadow, profile, tracking, translation, routing and forwarding reports from the original inputs. The single-rule partition and interface bindings changed. Refresh live approvals and backend reports. Keep the project `.bazelrc` and `control/go.mod` with the checkout used for verification.

**Migration to 0.0.11.** Regenerate routing and forwarding reports. The routing query and active inputs now have additional proof obligations. Refresh live approvals. The verifier checks ownership and link count when reusing proof files and when consuming an approval. See [proof storage](backend.md#proof-storage).

**Migration to 0.0.10.** Regenerate execution, routing and forwarding reports from the original files. Their binding terms or proof models changed. Keep `.work` on a trusted local filesystem that supports hard links. The verifier closes a new proof file before publishing its digest name. A different file under the same name stops verification. The operator must resolve that conflict.

**Migration to 0.0.9.** Regenerate shadow reports, translation and forwarding reports and any rejected profile, tracking or routing report. The shadow model and generated proof terms changed. Use a trusted local `.work` directory. The verifier requires a regular lock file owned by the current user with a single link. Invalid workspace entries can cause UNKNOWN.

**Migration to 0.0.8.** Recreate reports with the current proof sources. The shadow and routing models changed. Recheck validates the required model digests before opening the policy inputs and again after reproducing the evidence. For a backend decision, use [`RecheckLive`](backend.md#recheck-a-backend-report) and supply the original generation and comparison mode.

**Migration to 0.0.7.** Every mode of `recheck` and profile `replay` requires `spec_sha256`, even when the schema name is unchanged. For `shadows` the digest appears on the report and each row, including the report for an empty ACL. Regenerate reports that lack this field from the original documents. Keep a trusted, stable checkout throughout the operation. The checker compares file digests across the build, which detects persistent edits. These digests do not authenticate the source.

Go callers serving legacy PASS readers can keep using `approval.Receipt()` for `rattle-acl-engine/v1`. To reproduce historical reports use the revision that generated them. Current `recheck verify` requires v2. Run `verify` again on the original three files to produce it. Relabeling an old report cannot establish the missing model identities. Serialized reports never grant permission to write.

## Check every rule

Use [`control.CheckShadows(ctx, root, path, budget)`](../control/shadow.go) or run

```sh
.work/acl shadows examples/shadow.json >.work/shadows.json
.work/acl recheck shadows examples/shadow.json .work/shadows.json
```

The `ipv4-shadows/v1` report binds `input_sha256.acl` to the original bytes. Its `rules` array contains a [checked result](verification.md#check-one-rule-for-shadowing) for every zero-based position in order. The example yields NONE, PARTIAL, FULL, NONE. The separate `candidate_shadowing` list contains only indices 1 and 2, with labels `partial` and `full`. Go compares this diagnostic list against every AnTT-checked row. Both lists are empty for an empty ACL.

[One certificate](../specs/Shadow.antt) can cover consecutive rules. A rule is FULL if a single earlier rule matches the same protocol and contains both its address blocks and both port ranges. For example, a deny for `0.0.0.0/0` covers later `/32` sources when the other fields also match. Either action can shadow the later rule. ICMP ignores ports. PARTIAL requires a blocked packet and a live one that wins at this index.

For NONE, two CIDRs are disjoint if their addresses differ on the shorter prefix. This works for unequal prefix lengths. For PARTIAL, the diagnostic sweep saves the first cell won by each rule. The generator checks the proposed live packet against the rule and its full prefix of earlier rules. AnTT checks both witnesses, including cases where the first address in the rule is blocked. See the [work and proof limits](review-v0.0.8.md#shadow-lists).

When no single rule covers the target and no winning packet is available, the group can contain a partition proof. For example, two earlier rules for complementary `/1` sources cover a later `/0` when the other fields match. AnTT filters the original prefix to rules that intersect the target, proves that this preserves the existence of an earlier match on the target, then checks coverage over TCP, UDP and ICMP. An inconclusive grouping attempt can fall back to a separate proof for that position. See the [union and gap checks](review-v0.0.9.md#shadow-lists).

The scan and all per-rule checks share a work budget and a 90-second deadline. Any disagreement, unavailable proof or exhausted limit returns UNKNOWN with no partial list. To assess several deletions together, check the final policy with `remove`.

If one rule covers every address and port of a protocol, later rules of that protocol cannot win. The shadow sweep keeps that rule and omits subsequent cuts for that protocol. The [proof and reference tests](review-v0.0.10.md#shadow-analysis) still check each original position. A rule restricted to a subnet or one port cannot trigger this shortcut by itself. The public `diff` command applies the same shortcut independently to each ACL and counts the cells visited.

Several rules can jointly cover the full port range. For each protocol the engine considers source and destination ports separately. Each contributing rule must cover both address spaces and every port on the other axis. The engine sorts a temporary list of range positions, finds the shortest covering prefix and keeps the original rule order for decisions. Overlaps are allowed. An unrelated rule between two ranges stays in the prefix. A single port gap can leave a later rule reachable.

The same test applies to source and destination IPv4 ranges. Each contributing CIDR must span the opposite address space and both port axes. A rule that leaves only `255.255.255.255` uncovered still leaves a possible winner. See the [CIDR examples](review-v0.0.13.md#cidr-coverage) for the exact work budgets.

When one axis is insufficient, the engine tries [pairs of axes](review-v0.0.15.md#two-axis-coverage) in the first 32 rules of the protocol. TCP and UDP have six possible pairs, including the two addresses together and the two ports together. ICMP uses the two addresses. Within each band on the first axis, contributing rules must span the remaining dimensions and cover the second axis without gaps. If no pair covers the domain, TCP and UDP get one more bounded check.

The [three- and four-field search](review-v0.0.16.md#shadow-analysis) starts at the lowest address and port on each axis. It uses at most 32 rules and 63 splits per protocol. Every part must be covered before later rules can be skipped. A gap or an exhausted search keeps the original sweep, which can still run out of budget.

Both the list sweep and individual containment checks can skip cuts after coverage. AnTT still checks the full original evidence. The [port tests](review-v0.0.12.md#overlapping-ports) include a four-by-four grid and a 128-rule proof. The [earlier examples](review-v0.0.11.md#port-coverage) cover complementary ranges.

## Analytical reports

Both EQUIVALENT and DIFFERENT identify the exact proof sources. The schema is `ipv4-equivalence/v2` for `equivalent` and `ipv4-removal/v2` for `remove`. Alongside input, certificate and binding hashes, look for `coverage_sha256`, `input_model_sha256`, `packet_sets_sha256` and `spec_sha256`. The last field identifies the [core classification specification](../specs/Lib.antt). The checker verifies the core digest before and after building. Keep the entire trusted checkout stable throughout verification and use. Removal also includes `removal_sha256`. A difference retains its checked witness.

```go
eq, err := control.CheckEquivalent(ctx, root, current, candidate, control.DefaultBudget)
if err != nil { return err }
fmt.Println(eq.Schema, eq.Status, eq.Coverage, eq.Model, eq.Sets, eq.Spec)
rm, err := control.CheckRemoval(ctx, root, current, positions, control.DefaultBudget)
if err != nil { return err }
fmt.Println(rm.Schema, rm.Status, rm.Coverage, rm.Model, rm.Sets, rm.Spec, rm.RemovalModel)
```

For unversioned reports, use the original engine revision and matching sources for historical reproduction. To migrate, run [the CLI commands below](#recheck-a-report) with the original files and removal positions, keeping new and historical reports separate. Adding hash fields by hand cannot attest to an earlier run. A missing, stale or invalid digest makes recheck exit 2. Reproduced equality exits 0 and a reproduced difference exits 1.

## Batch removal

The read-only `remove` command takes an original ACL and a nonempty list of distinct zero-based original positions. It never writes the input. This example removes one of two identical denies, then tries removing both.

```sh
cat > .work/repeated.json <<'JSON'
[
  {"action":"deny","protocol":"tcp","src":"198.51.100.0/24","dst":"192.0.2.10/32","sport":[0,65535],"dport":[443,443]},
  {"action":"deny","protocol":"tcp","src":"198.51.100.0/24","dst":"192.0.2.10/32","sport":[0,65535],"dport":[443,443]},
  {"action":"permit","protocol":"tcp","src":"198.51.100.0/24","dst":"192.0.2.10/32","sport":[0,65535],"dport":[443,443]}
]
JSON
.work/acl remove .work/repeated.json 0
.work/acl remove .work/repeated.json 1 0 || test "$?" = 1
```

The first result is EQUIVALENT with `old_to_new` equal to `[null,0,1]`. The second is DIFFERENT. The witness for TCP port 443 changes from deny at 0 to permit at 0. Reclassify the packet against the original ACL and the returned `final` array to reproduce that difference. Null denotes a removed position in the map and an implicit deny in a decision.

[CheckRemoval](../control/removal.go) sorts a copy of the positions and constructs the surviving rules in original order. A checked [AnTT equality](../checks/proofs/Removal.antt) binds the requested positions, exact submitted rows and map to the same documents used for access comparison. The final digest covers the compact JSON array. A DIFFERENT report includes that array only to explain the difference.

In Go, call `r, err := control.CheckRemoval(ctx, root, current, positions, budget)`. On EQUIVALENT, `r.Recommend(ctx, current, positions)` rechecks the original bytes, canonical set, report, current proof models and both stored proof terms. It snapshots the proposed bytes before validation and returns that checked copy. Callers must synchronize concurrent access to mutable fields. A deserialized report cannot issue a recommendation. Stop on any error. The toolchain, model sources and checker must remain trusted. Check the proposed result separately against the operator policy and live state before any installation.


## Extended models

Use the same command and place any flags before the inputs. Each extended check writes JSON. Among these commands, the [backend](backend.md) produces a single-use approval in the calling Go process. The CLI prints its report and exits.

| Command | Positional inputs | Scope |
| --- | --- | --- |
| `shadow` | ACL, zero-based index | [One rule](verification.md#check-one-rule-for-shadowing) |
| `shadows` | ACL | [Every position and the complete shadow list](#check-every-rule) |
| `profile-measure` | current, candidate, operator | [Checked dual-stack volumes](profile-measure.md) |
| `profile` | current, candidate, operator | [IPv4, IPv6, interfaces and zones](profile.md) |
| `replay` | same three inputs, saved FAIL report | Recheck the witness against these snapshots |
| `execution` | program, query | [Hook order and chain traversal](execution.md) |
| `tracking` | current, candidate, operator | [Connection state](tracking.md) |
| `translation` | current, candidate, operator, bindings | [NAT choices and replies](translation.md) |
| `routing` | current, candidate, operator, routes, query | [Forwarding decisions](routing.md) |
| `forwarding` | current, candidate, operator, bindings, routes, pin | [Tracked IPv4 forwarding](forwarding.md) |
| `backend -generation N` | current, candidate, operator, running | [Full IPv4 table snapshot](backend.md) |

`execution`, `routing`, `forwarding` and `translation` use structural limits and require the default budget. Pass `control.DefaultBudget` when calling them through Go.

Use `control.Inspect` for the offline network models and `control.CheckShadow` for a single rule. A profile result cannot be used as an IPv4 transaction. Use [batch removal](#batch-removal) to check the final ACL for a set of deletions.

## Verification

Use the [toolchain and namespace prerequisites](verification.md#verify-locally). Run the commands from the repository root with both original release source commits available.

```sh
scripts/verify.sh
ACL_REQUIRE_HISTORY=1 scripts/verify.sh --go
(cd control && go test -run '^$' -bench BenchmarkCompareEdge -benchmem -count=3)
scripts/verify.sh --netns
```

The script runs Go packages serially because both the CLI and the library use the same exclusive proof workspace. Use `go test -p 1 -timeout=40m` for direct multi-package runs. The 40-minute limit applies to each test package. Individual proof builds still have a 90-second deadline.

The first command builds the Rattle consumers and runs vet and offline checks. The second runs Go tests including [kernel transactions](../control/kernel_test.go), reusing the built wire probe. It requires user and network namespaces, `unshare`, `ip`, `ping` and `nft`.

Both `--go` and `--netns` require the five [guest power cuts](backend.md#recovery-tests). Set `ACL_QEMU` to an absolute path or put a trusted `qemu-system-x86_64` on PATH. Both modes check every required result. The Go-only run uses a temporary log and leaves the full-suite evidence untouched.

The [traffic test](../control/traffic_test.go) checks permitted and denied TCP, UDP and ICMP and confirms a counter increment at the expected rule. The tests exercise a rejected batch, kernel readback, successful replacement and rollback for 0 → 1 → 0, 0 → 8 → 0 under both live approval modes, 0 → 9 → 0, 2 → 3 → 2 and 128 → 131 → 128 rules. The 1,024-rule example first exhausts the default budget, then succeeds with an explicit 5,000,000-unit budget.

The benchmark measures the Go semantic comparison of normalized inputs. The generator and policy sizes are fixed in the test. The [lookup comparison](verification.md#lookup-measurements) measures per-packet Rattle classification. See [scaling](scaling.md) for the separate proof benchmark.

The [full suite](../scripts/verify.sh) requires both package summaries and all [mandatory top-level and nested results](../scripts/required-tests.txt). An omitted required PASS, a skip or a failure prevents a new receipt. The [audit procedure](review-v0.0.2.md#reproduce-the-review) explains how to validate an existing receipt.

The full command also checks the [original source archives](../control/archive_test.go) against Git, runs the negative proof suite and compares the models with [isolated Linux routers](../control/topology_test.go). Use a checkout containing all three archive source commits. Only this command writes `.work/full-e2e.sha256`. The control module and its tests require no third-party Go packages or Python interpreter.

## Checked volumes

Use the same three files as for `verify`.

```sh
.work/acl measure examples/current.json examples/candidate.json examples/operator.json
```

The candidate opens 256 × 256 × 65,536 TCP headers. The operator allowed only one destination. The `ipv4-volumes/v1` report keeps five fields in `counts`. In this example `added` is `4294967296`, `unauthorized` is `4278190080` and `removed`, `missing_management` and `isolation_violation` are zero. All counts are decimal strings. They measure distinct normalized headers, independent of traffic frequency. An ICMP address pair has a single port encoding.

The separate `impact` object uses the same partition.

| Field | Headers counted | Example |
| --- | --- | --- |
| `same_action_new_index` | The action stays the same and the winning zero-based position changes. An explicit deny and implicit deny have different positions. | `"0"` |
| `violating` | At least one invariant fails. Each header counts once. | `"4278190080"` |
| `unauthorized_and_forbidden` | A new permit lies outside the operator exceptions and breaks isolation. | `"0"` |

Splitting one permit into two can preserve access and change the index for part of its range. A replacement rule at the same position with the same verdict leaves the index count unchanged. Missing management requires denial, so it cannot overlap either violation that requires a permit. To reproduce `violating`, add the three individual violation counts and subtract `unauthorized_and_forbidden`.

[Engine.Measure](../control/measure.go) partitions all three protocols even when a violation is already known. [Measure.antt](../specs/Measure.antt) requires every cut to be internal and every leaf to have uniform first-match decisions. The checker evaluates the product of the four inclusive widths for each matching leaf. It checks eight sums against the independently decoded input documents. The theorem `checked_cardinality` equates a checked tree sum for any audit predicate with a finite sum of indicator values over normalized packet headers. The binding instantiates it eight times. ICMP contributes only the zero port pair. The scan's bulk shadow labels remain diagnostic.

`input_sha256` records the current, candidate and operator file hashes. The separate `input_model_sha256` field identifies `Input.antt`. Regenerate older development reports that lack `impact` or contain a single string in `input_sha256`. Rechecking requires the full report.

At most 2,048 leaves share the work budget. The proof size and time limits of the verifier apply. A failed check returns no counts. Exit zero means the measurement succeeded, even when violations are nonzero. For a decision use `verify`.

## Recheck a report

Use `acl recheck MODEL OPERANDS... REPORT` with the original files, indices and budget. In Go, pass the operands as strings to [`control.Recheck(ctx, root, model, operands, report, budget)`](../control/recheck.go). Use the original zero-based index for `shadow` and the original set of distinct positions for `remove`.

```sh
.work/acl verify examples/current.json examples/approved.json examples/operator.json >.work/pass.json
.work/acl recheck verify examples/current.json examples/approved.json examples/operator.json .work/pass.json
.work/acl equivalent examples/approved.json examples/split.json >.work/equivalent.json
.work/acl recheck equivalent examples/approved.json examples/split.json .work/equivalent.json
.work/acl shadow examples/shadow.json 2 >.work/rule.json
.work/acl recheck shadow examples/shadow.json 2 .work/rule.json
.work/acl remove examples/shadow.json 2 >.work/removal.json
.work/acl recheck remove examples/shadow.json 2 .work/removal.json
.work/acl routing examples/current.json examples/route-candidate.json examples/route-operator.json examples/route-primary.json examples/query-primary.json >.work/primary.json
.work/acl recheck routing examples/current.json examples/route-candidate.json examples/route-operator.json examples/route-primary.json examples/query-primary.json .work/primary.json
.work/acl measure examples/current.json examples/candidate.json examples/operator.json >.work/volumes.json
.work/acl recheck measure examples/current.json examples/candidate.json examples/operator.json .work/volumes.json
```

In addition to the examples above, `recheck` supports [`shadows`](#check-every-rule), [`profile-measure`](profile-measure.md), `profile`, `execution`, `tracking`, `translation` and `forwarding`. To reproduce a backend approval or rejection, use [the backend flags and `RecheckLive`](backend.md#recheck-a-backend-report). It compares the entire report, including hashes, proof identifiers, witnesses, traces, original positions and survivor maps. It never opens proof paths supplied in the report. The limit is 4 MiB. JSON object key order and whitespace may differ. Duplicate keys, changed fields and incomplete reports fail. Use the original input **bytes**, including whitespace. A different generation or model requires a fresh decision.

A reproduced FAIL remains a rejection. For execution, MATCH describes the requested query. For `shadows`, MATCH confirms both lists. For measurements, MATCH confirms both `counts` and `impact` and the complete evidence. The measurement example returns MATCH despite 4,278,190,080 unauthorized headers. Use `verify` for a policy decision. The output contains the model and status without any transaction or recommendation. This operation checks reproducibility, without authenticating the original sender. The earlier `replay` command continues to check dual-stack FAIL witnesses and permits obsolete proof paths.

Keep all inputs and the saved report stable for the whole call. After verification, the checker reads every input path again and compares the bytes by SHA-256 with the freshly proved snapshot. It also rereads the report and requires the original bytes from the start of the call. A missing file or a detected change returns UNKNOWN. Sequential reads cannot rule out a change that was undone between reads or a later write. The caller must provide a consistent snapshot and protect it through use.
