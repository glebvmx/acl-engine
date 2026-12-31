# Engine 0.0.17 verification review

[Checklist](roadmap-v0.0.17.md) · [Milestones](../ROADMAP.md#current-milestones) · [Baseline v0.0.16](https://github.com/glebvmx/rattle-acl-engine/tree/2c340ac989eb2a3637f65e09aaf65059881f6342)

## Diagnostic comparison

**A1–A5, B1–B5.** A rule can introduce many boundaries even if an earlier rule always wins. The [diagnostic sweep](../control/diff.go) now looks for a prefix that covers a whole protocol before forming cells. It does this separately for the current, candidate, exception, management and forbidden ACLs. Coverage in one list says nothing about any other list.

For every packet of that protocol, at least one rule in a covering prefix matches. Its first matching rule therefore has the same index and action as in the full list. The discarded suffix has zero winning volume. The sweep still computes shadow labels for the entire candidate and replays each reported packet against all five original lists. The first corner of each change or violation stays the same because removing redundant cuts preserves the first packet in traversal order.

The [three- and four-field fixtures](../control/volume_union_test.go) have an empty current ACL and no operator constraints beyond strict non-expansion. Each candidate has 128 TCP rules. Both unpruned runs exhaust 10,000,000 units. These counts include the empty UDP and ICMP cells.

| Fields | TCP rules retained | Cells | Comparison units | Added TCP volume |
| --- | ---: | ---: | ---: | ---: |
| Both addresses and source port | 8 | 11 | 537 | 7 × 2⁹³ |
| Both addresses and both ports | 16 | 19 | 643 | 15 × 2⁹² |

The [Go checks](../control/diff_prefix_test.go) verify the volumes and original winner. The [Rattle fixture](../control/fixtures_test.go) classifies the first added packet of the second case against all 128 rules. TCP destination port 32,768 with both addresses and the source port zero must select permit at index 1. The remaining seven examples cover an unconditional rule, complementary ports, overlapping ports, CIDRs, a mixed rectangle, an address pair and a port pair.

## Limits and reproduction

**A6, B6–B8, C1.** The original scan charge includes every rule. As in [shadow analysis](review-v0.0.16.md#shadow-analysis), prefix selection has separate bounds. A gap or an inconclusive search retains the full traversal, which can still exhaust its budget. Compare is diagnostic. Its outputs cannot authorize a transaction.

The [CLI test](../control/cmd/acl/main_test.go) checks a covered deny at 41 units and UNKNOWN at 40. The [EDGE-IN measurements](scaling.md#peak-partition-storage) cover 32 rows for disjoint and nested inputs. None of those policies covers a whole protocol early. The work, traversal storage and results match the baseline. Temporary prefix search buffers fall outside the traversal measurements.

The [verification procedure](verification.md#verify-locally) requires all 450 previous names plus three new tests. The two full modes check 453 results each, including 162 top-level tests. The nine bounded milestones retain their scope. The standalone library stays at 0.0.2.
