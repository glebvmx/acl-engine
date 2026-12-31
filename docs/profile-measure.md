# Count changed headers by interface pair

[Profile inputs](profile.md#inputs-and-meaning) · [Core proofs](core-v0.0.4.md) · [Engine checklist](roadmap-v0.0.19.md)

Use `profile-measure` to count the impact of a policy change, including violations after the first one. Use `profile` for the decision and `replay` for its witness. Neither command authorizes installation. The [IPv4 measure](go.md#checked-volumes) command retains its own input format and schema.

## Try one WAN change

With the [pinned toolchain](verification.md#verify-locally) and [CLI](go.md#commands), run these commands in the repository root.

```sh
.work/acl profile-measure examples/profile-approved.json examples/profile-rejected.json examples/profile-operator.json >.work/wan-counts.json
.work/acl recheck profile-measure examples/profile-approved.json examples/profile-rejected.json examples/profile-operator.json .work/wan-counts.json
```

A successful measurement exits 0. This example returns 30 rows and rechecks as MATCH. The only nonzero row describes the UDP header from `[::1]:43000` to `[::1]:42000` on WAN input. Rule 1 changes deny to permit. An exception covers the addition, while isolation still forbids the header. The same change produces FAIL from `profile`.

```json
{
  "ingress": "name:wan0",
  "egress": "absent",
  "family": 6,
  "counts": {
    "added": "1", "removed": "0", "unauthorized": "0",
    "missing_management": "0", "isolation_violation": "1"
  },
  "impact": {
    "same_action_new_index": "0", "violating": "1",
    "unauthorized_and_forbidden": "0"
  }
}
```

Removing the WAN exception changes `unauthorized` and `unauthorized_and_forbidden` to `"1"`. The union `violating` stays at `"1"`. Reversing the original operands leaves only `removed` at `"1"`.

## Report contract

The top-level object uses `schema` equal to `dual-stack-volumes/v1`. It contains the following fields and no verdict, approval, ruleset or transaction.

| Fields | Meaning |
| --- | --- |
| `rows` | Array of complete rows in the order below, including all-zero rows. |
| `work`, `leaves` | JSON integers for traversal units spent and terminal boxes across all six roots of every pair. |
| `input_sha256` | Object of SHA-256 hex digests of the exact `current`, `candidate` and `operator` bytes. |
| `spec_sha256`, `coverage_sha256`, `network_sha256`, `interfaces_sha256`, `profile_sha256`, `measure_sha256`, `mixed_sha256`, `profilemeasure_sha256` | SHA-256 digests of the specification and proof models. |
| `certificate`, `binding` | Content-addressed references of the form `.work/<sha256>.antt`. Recheck regenerates both proofs. It never opens paths taken from the report. |

Order both axes by `absent`, `other`, then `name:<interface>` in ascending ASCII name order. Iterate ingress first, egress second and numeric family 4 then 6. Skip only the pair with both sides absent. With N names this gives exactly 2 × ((N + 2)² − 1) rows. A same-link forward pair is valid. The residual slot `other` is one class of present, unnamed interfaces. A packet can have the same header in multiple contexts. Do not sum the rows to estimate distinct packets or traffic.

All eight counters are decimal strings with no sign, whitespace, exponent or leading zeros except `"0"`. A transport header includes both 16-bit ports. Control traffic uses one normalized zero port pair. The [eight sets](go.md#checked-volumes) use the same definitions for both families. `same_action_new_index` includes a shift from implicit to explicit deny. Violations count a union, with only unauthorized access and isolation capable of overlapping.

Invalid inputs, exhausted limits, cancellation and incomplete proofs return UNKNOWN and exit 2 without any rows. A recheck requires exact agreement of the regenerated JSON values, including order of rows, proofs and all digests. A stale, partial or extended report also yields UNKNOWN. JSON object key order is irrelevant.

## Go and proof boundary

Call `control.NewEngine(ctx, files, budget)` followed by `engine.MeasureProfile(ctx, root)` to reuse an immutable three-document snapshot. Alternatively, `control.Inspect(ctx, root, "profile-measure", paths, budget)` captures the files for one call. Keep files stable across capture. For [recheck](go.md#recheck-a-report), keep the inputs and report stable through the final drift check.

Go validates all five lists, including shadowed rules, resolves the inventory and proposes partitions. At every leaf it replays a representative on the original lists. Products and sums use arbitrary-precision integers. [ProfileMeasure](../checks/proofs/ProfileMeasure.antt) derives the enable bits from the original guards, preserves original positions and reduces each pair to the [Core certificate](../specs/Mixed.antt). Its `Grid` type checks each ingress line and consumes exactly two results per egress in order. The binding reprojects the output labels and fields and checks the input hashes, names, zone assignments, ordered guards and packet predicates. The caller, snapshot consistency, JSON decoding, hashing, translation to AnTT, compiler and checker remain trusted. The domain excludes fragments, routing, NAT, connection state and live IPv6 installation.

## Limits and evidence

The [profile limits](profile.md#evidence-and-limits) apply. One work budget and 2,048 leaves cover the whole grid. Each proof module has a 4 MiB limit and the checker has a 90-second deadline. The WAN example uses 4,266 units and 114 leaves. A budget of 4,265 fails.

The [scale fixture](../control/profile_measure_test.go) uses empty lists and one zone for all names. These are individual measurements on the build host with Go 1.24.4 and the pinned offline Rattle compiler. Elapsed time includes generation and proof checking with a warm Bazel server. Timing is excluded from the report.

| Names | Rows | Work | Leaves | Certificate bytes | Binding bytes | Elapsed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 6 | 270 | 18 | 3,009 | 3,478 | 1.80 s |
| 2 | 30 | 1,350 | 90 | 9,245 | 4,644 | 1.83 s |
| 12 | 390 | 17,550 | 1,170 | 103,505 | 21,162 | 2.00 s |

[Engine source](https://github.com/glebvmx/rattle-acl-engine/commit/392ca7ba309fef553038a4fb73192f018b159a63) uses [Core source](https://github.com/glebvmx/rattle-acl-engine/commit/0487534e1c60e1ad36fbc0f8a9288d3ac9ab7003) and the [original archive](https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/65bc357cc43ad21d49d0a47014bc290b96112575/dist/rattle_net_acl-0.0.4.tar.gz) with SHA-256 `4d4875b800f8d975b270fb20889f3802eb85678efed7080eeed56b20c7bd16a7`. Reuse those bytes. For migration install matching Engine and proof sources, regenerate saved reports from the original files and refresh live approvals. The existing live boundary remains IPv4 only.

Run [offline verification and both full suites](verification.md#verify-locally) on the reviewed integration commit. Each full run must contain all [473 named results](../scripts/required-tests.txt), including five guest power cuts. The [CLI test](../control/cmd/acl/profile_measure_test.go) covers MATCH, input drift and report mutations. The Go tests also check the 2^288 IPv6 TCP universe, a one-header gap, ICMPv6, index changes, zone swaps, IPv4 agreement, small enumerated windows and rejected proofs.

```sh
(cd control && go test -count=1 -v -run '^TestProfileVolumesScale$' .)
scripts/verify.sh
scripts/verify.sh --go
scripts/verify.sh --netns
sha256sum --check --quiet .work/{full-e2e,e2e,proofs}.sha256
```

The final receipt binds the full Go log, source hashes and proofs. Record the review, CI and receipt against the same integration SHA. Verification of the two release tags and downloaded assets follows authorized publication.
