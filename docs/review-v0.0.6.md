# Engine 0.0.6 verification review

[Checklist](roadmap-v0.0.6.md) · [Milestones](../ROADMAP.md#current-milestones) · [Previous review](review-v0.0.5.md)

At [0.0.5](https://github.com/glebvmx/rattle-acl-engine/tree/e67f224196c59941c4be5d4fb16df89e97860f13), the reference shadow scan hit the 90-second deadline. Equivalence and removal reports omitted proof model identities. Writer interruption tests started after journal creation. The checks below reproduce these three gaps and exercise nine bounded milestones. The standalone core remains at 0.0.2.

## Shadow scans

[A1 and A2](../control/shadow_batch_test.go) use the [EDGE-IN generator](../control/fixtures_test.go) with the terminating newline. The disjoint current file has SHA-256 `1842f84c6865a411dd3c853588e7e560695bacddaa9298eaed7942bcc109b88b`. Each row below represents one full policy. Work includes the independent diagnostic sweep and proof proposal generation. The last two columns give bytes per AnTT document.

| Ports | Policy | Rules | Sweep | Generation | Certificate | Binding |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Disjoint | Current | 128 | 18,115 | 8,256 | 23,731 | 20,023 |
| Disjoint | Approved | 131 | 53,634 | 8,646 | 24,289 | 20,474 |
| Disjoint | Rejected | 131 | 53,634 | 8,646 | 24,288 | 20,476 |
| Overlapping | Current | 128 | 18,115 | 24,636 | 43,639 | 20,023 |
| Overlapping | Approved | 131 | 53,634 | 25,190 | 44,197 | 20,474 |
| Overlapping | Rejected | 131 | 53,634 | 25,190 | 44,196 | 20,476 |

In a serial development run with Go 1.24.4, the 128-rule disjoint scan and recheck took 3.01 and 2.31 seconds. The repeat took 2.35 and 2.44 seconds. All six pairs returned complete lists and MATCH. The test logs per-position charges and times for each run. The baseline used 1,828,407 units to generate individual proposals including the sweep in a separate enlarged-budget experiment. Generation alone does not verify a policy.

The regression compares all 780 positions against the single-rule generator outside the measured calls. A separate first-match evaluator reads the original JSON and uses Go's `netip.Prefix.Contains` and inclusive port ranges. It replays the 378 blocked/live pairs and checks that swapping the two packets fails. The three disjoint cases require zero such pairs.

[Shadow.antt](https://github.com/glebvmx/rattle-acl-engine/blob/f15464c46fc9cf56a3f7567eb211b75934b41dbb/checks/proofs/Shadow.antt) checks the ordered labels against the original prefix at each position. Partial overlaps need two concrete packets and the live packet's first winning position. A list with a missing label or a false clear claim fails. [The generator](../control/shadow_batch.go) falls back to individual proofs for full shadows and other inconclusive cases, charging the failed attempt as well. Complex lists can still yield UNKNOWN. Limits remain 1,000,000 default work units, 90 seconds per scan and 4 MiB per generated document.

## Reproduction and limits

| ID | What the check establishes |
| --- | --- |
| A3, A4 | [CLI](../control/cmd/acl/recheck_test.go) checks both outcomes of both [v2 reports](go.md#analytical-reports). Missing, null or forged model digests, a change to model bytes alone and source whitespace drift invalidate evidence. [Recommendation tests](../control/removal_test.go) change each dependency in a disposable copy, including the imported `specs/Lib.antt` definition of `classify`. |
| A5, A6 | [Writer and guest](backend.md#recovery-tests) stop before rename, before directory sync, after sync, before readback and after readback. The [supervisor](../control/recovery006_test.go) checks ambiguous records, re-entry, both TCP services and the need for new authority. These tests cover virtual storage and an isolated namespace. |
| B1 | [Measure.antt](../checks/proofs/Measure.antt) proves equality to an independent indicator sum over TCP, UDP and canonical ICMP. Each of eight totals instantiates the theorem. [Enumeration and mutation tests](../control/measure_test.go) separately check the Go projection and reject altered totals. |
| B2 | [Profile tests](../control/models_test.go) verify six regenerated proof pairs across PASS and FAIL. Each of twelve cross-pairs must fail at `bound_hashes`. Changing a zone also exercises a semantic failure. |
| B3 | The [independent matrix](../control/execution_test.go) covers two families, three hooks and two ports. [Isolated traffic](execution.md) checks traces and counters including a later drop. |
| B4 | [Tracking](tracking.md) distinguishes six proof views from four observed Linux views. After restoring the safe policy the established flow and a new tuple have different outcomes. |
| B5, B6 | [Limits](../control/network_limits_test.go) check 128 translations and 32 paths on one and multiple flows, the last failing choice, excess sizes and interrupted checks. [Reply filtering](translation.md) observes both directions after restoring the reply tuple. Allocation and inventory remain supplied inputs. |
| B7 | [IPv6 tests](../control/paths_test.go) check tunnel, fallback and multipath, row identity, metric, witness changes and stale generations. The [router observation](routing.md) checks lookup only. |
| B8 | [TCP and ICMP probes](../control/live006_test.go) exercise both approval modes, first winners, explicit and implicit drops, response counters, independent readback and rollback in the limited IPv4 input table. |

## Accept one revision

C1 requires all 203 previous named results and 45 additions, including 92 top-level tests in total. The [gate](../scripts/check-results.sh) removes each required result in turn and checks both package summaries. Use [the pinned tools](verification.md#verify-locally) including Bazel 9.3.1 and Rattle `3237c1496bb7566637d2bacf51c67d8c984d4e56`. Use a disposable Linux host with the [guest prerequisites](backend.md#recovery-tests), full Git history, Python unavailable and a trusted absolute `ACL_QEMU` path.

```bash
set -euo pipefail
export ACL_REQUIRE_HISTORY=1 LC_ALL=C ACL_QEMU
test -x "$ACL_QEMU"
bash scripts/check-results.sh --self-test
scripts/verify.sh
scripts/verify.sh --go 2>&1 | tee .work/go-only.log
bash scripts/check-results.sh .work/go-only.log
scripts/verify.sh --netns
bash scripts/check-results.sh .work/control-go.log
sha256sum -c .work/full-e2e.sha256 .work/e2e.sha256 .work/proofs.sha256
```

Keep the two package timings from each full log. The timeout is 20 minutes per package. Compare the [tree and receipt](review-v0.0.5.md#reproduce-acceptance) against the independently reviewed SHA. Require the [main push workflow](https://github.com/glebvmx/rattle-acl-engine/actions/workflows/ci.yml) for that SHA, unchanged core archives and the same revision and receipt in monitoring. Portable CI checks formatting, archives and short tests. Only the isolated suite exercises the proof toolchain, guest and live network cases. The nine bounded milestones retain their stated limits.
