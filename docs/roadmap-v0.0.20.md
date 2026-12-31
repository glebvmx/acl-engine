# Rattle ACL Engine 0.0.20 roadmap

[Project roadmap](../ROADMAP.md) · [Engine 0.0.19 baseline](profile-measure.md) · [Core 0.0.5 plan](core-roadmap-v0.0.5.md) · [Audit findings](rfc-audit.md)

**Proposed.** Close the input differences in E01–E02 and the evidence gaps in E10–E11 and E13. Keep the live transaction restricted to the existing IPv4 INPUT table. Offline measurements grant no permission to change a firewall.

## A. Align offline IPv4 inputs

- [ ] **A1. Freeze the baseline.** Use the [audit candidate and operator](rfc-audit.md#input-differences) in Go and CLI fixtures. Record both current outcomes for every row below before changing either path. Include source and destination fields and all five lists.
- [ ] **A2. Accept the common spellings.** Extend IPv4 `measure` to match the profile for these spellings. Parse one to three decimal prefix digits with a value in 0–32. Treat the integer token `-0` as zero in port positions. Retain valid host bits, then mask them. Reject a fourth digit, /33, negative nonzero ports, fractions, exponents, overflow, reversed intervals and duplicate keys.
- [ ] **A3. Bind the submitted values.** Check [measurement generation](../control/measure.go), [input rows](../control/terms.go) and [AnTT decoding](../checks/proofs/Input.antt) together. Cover the 19-character `255.255.255.255/032` and port zero. Retain the submitted CIDR spelling in the binding and hash the original JSON bytes. Reject a forged base, prefix length or port even if the decision stays the same.
- [ ] **A4. Compare results and protect the live path.** For unguarded IPv4 fixtures compare all eight totals in each IPv4 profile row against `measure`. Require zero IPv6 totals. Recheck both reports, then change only the spelling and require refusal of the old report. Keep the current [IPv4 verifier](../control/policy.go) and [batch](../control/batch.go) input restrictions, including rejection of /032 and negative zero.

| Source suffix | First source port | 0.0.19 measure | 0.0.19 profile-measure | Proposed result for both measurements |
| --- | ---: | --- | --- | --- |
| /32 | 0 | accept | accept | same /32 counts |
| /032 | 0 | reject | accept | same as /32 |
| /08 | 0 | accept | accept | same as 192.0.0.0/8 for the audit source |
| /32 | -0 | reject | accept | same as integer 0 |
| /32 | 65536 | reject | reject | UNKNOWN, exit 2 and no counts |

Acceptance in this table means a complete checked measurement. For the empty current and operator with a single UDP /32 to /32 permit and both full port intervals, added, unauthorized and violating are each `2^32`. Changing only the source to /8 raises each to `2^56`. The other five fields remain zero.

## B. Check report dependencies independently

- [ ] **B1. Define the expected model set in tests.** Read the eight models listed below from their explicit paths, hash their bytes and compare the exact keys and values against a fresh [profile report](profile-measure.md#report-contract). Keep the test oracle independent of `analysisDeps`, `modelKey` and the production path resolver.
- [ ] **B2. Require sixteen early refusals.** Starting from the valid report, delete each pin in turn, then replace each with a well-formed stale digest. Call [Recheck](../control/recheck.go) with unavailable operands. Require the specific missing or changed model error before operand access or proof work, with no MATCH. Restore the original after each case.
- [ ] **B3. Check replay and drift.** Require a positive CLI recheck with the original inputs. In private copies, change model bytes while keeping the old report, then exercise an extra field, a changed count and a changed input. Require UNKNOWN and exit 2. Recheck the intact original again and verify that report paths never select a proof.
- [ ] **B4. Cover the Go and CLI failure contract.** Include cancelled checking, an exhausted work budget and an incomplete proof. Require a Go error without a usable report and CLI refusal without partial rows where applicable. Preserve a valid zero report and a complete report with violations as separate controls.

| Expected key | Source | Expected key | Source |
| --- | --- | --- | --- |
| `spec_sha256` | [Lib](../specs/Lib.antt) | `coverage_sha256` | [Coverage](../specs/Coverage.antt) |
| `network_sha256` | [Network](../checks/proofs/Network.antt) | `interfaces_sha256` | [Interfaces](../checks/proofs/Interfaces.antt) |
| `profile_sha256` | [Profile](../checks/proofs/Profile.antt) | `measure_sha256` | [Measure](../specs/Measure.antt) |
| `mixed_sha256` | [Mixed](../specs/Mixed.antt) | `profilemeasure_sha256` | [ProfileMeasure](../checks/proofs/ProfileMeasure.antt) |

## C. Observe the IPv4 input path

- [ ] **C1. Establish the observation points.** Reuse the [namespace harness](../control/kernel_test.go) and [test topology](../control/topology_test.go). Use a disposable sender and receiver, a dedicated flow and a checked UDP permit. Record the kernel and nft versions, packet at ingress, fragment fields at INPUT, ordered counter deltas and socket delivery. Keep observers separate from the generated batch. Refuse to run in the host namespace.
- [ ] **C2. Check DF, MF and offset independently.** Exercise an intact DF-only datagram, an initial fragment with MF and a later fragment with nonzero offset. Check the rendered mask `0x3fff` against a field-based expectation. At a hook where fragments remain visible, require the drop before port matching. Report explicitly where a fragment was observed.
- [ ] **C3. Distinguish reassembly from loss.** Send a complete fragment set and an incomplete set separately. For the complete set observe the original fragments and require one reassembled UDP packet at INPUT and one delivery. For the incomplete set record where observation stops. Require a guard delta to claim a guard drop. Keep unobserved paths open.
- [ ] **C4. Isolate truncated headers.** Compare a UDP header too short to read the port pair against a complete control. Require no delivery of the truncated datagram. Record any earlier discard and the actual hook and counter results. Keep this observation separate from a proof about [normalized frames](../checks/proofs/Backend.antt).

| What reaches the generated INPUT chain | Guard delta | Permit rule delta | Expected delivery |
| --- | ---: | ---: | --- |
| Complete matching UDP with DF only | 0 | 1 | one datagram |
| Visible MF or nonzero offset | 1 per fragment | 0 | none |
| One complete matching UDP after reassembly | 0 | 1 | one datagram |
| Confirmed absence at INPUT | 0 | 0 | none |

Linux may reassemble local traffic before INPUT. If the kernel cannot expose fragments there, test the mask separately at an earlier isolated hook and label that result with its actual hook. It cannot certify a live INPUT drop. Preserve the [existing limitation](linux.md#supported-transaction).

## D. Qualify the version pair

- [ ] **D1. Integrate the pinned Core.** After [Core D2](core-roadmap-v0.0.5.md#d-qualify-the-core), verify the original archive bytes and import them in a clean client. Run the shared protocol and mapped-address cases. Update version references and model pins together. Document report regeneration, approval refresh and examples of invalid Core input, offline UNKNOWN and an observed guard drop.
- [ ] **D2. Require named regressions.** Extend the [473-result baseline](../scripts/required-tests.txt) with the new checks. Retain the previous tests, exact and counter approvals, readback, recovery and both live drift controls. Validate RUN and PASS names, order and nesting with [check-results.sh](../scripts/check-results.sh). Count nested kernel helpers separately. A missing observation cannot be marked passed by skipping the case.
- [ ] **D3. Run the full suite under a watchdog.** Require the sequence below on the exact reviewed integration commit. Record Core and Engine source commits, archive pin, suite manifest, receipts, reviewer decision and successful push CI. Verify tags and downloaded bytes only after an authorized release.

### E2E evidence

Use the [pinned environment](verification.md#verify-locally) on an isolated Linux test host. Preserve the preceding receipt before the network run. Keep one writer, record the starting commit, tree and input hashes and supervise the following commands in order.

```bash
scripts/verify.sh
scripts/verify.sh --go
scripts/verify.sh --netns
sha256sum --check --quiet .work/{full-e2e,e2e,proofs}.sha256
```

Monitor the process, lock, log progress and source hashes. On a stall or interruption inspect the existing process and journal before retrying. Require clean exits, unchanged inputs, complete logs, zero skipped cases and five passing guest power cuts in each full run. Check both full logs and retain the receipt digest. A baseline run on Core 0.0.4 and Engine 0.0.19 leaves the proposed items open.
