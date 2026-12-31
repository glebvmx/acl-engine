# Engine 0.0.17 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.17.md) · [Previous checklist](roadmap-v0.0.16.md)

A tick records an implemented check. Each candidate needs its own C1 results. The core stays at 0.0.2.

- [x] **A1** Use the shadow sweep's complete-prefix search in diagnostic comparisons.
- [x] **A2** Select the visible prefix independently for each protocol in each of the five ACLs.
- [x] **A3** Validate every original rule. Preserve order, indices and effective volumes.
- [x] **A4** Retain the 32-rule probe and 63-split limit for higher dimensions. Keep all rules when coverage is inconclusive.
- [x] **A5** Replay witnesses on the full lists. Keep proofs, measurement and transaction checks independent.
- [x] **A6** Document the change to diagnostic cell counts. Preserve the core and both archives.
- [x] **B1** Compare the three-field TCP input in 11 cells and 537 units.
- [x] **B2** Compare the four-field TCP input in 19 cells and 643 units. Check the first added packet in Rattle.
- [x] **B3** Finish all nine 128-rule coverage fixtures at the default comparison budget.
- [x] **B4** Compare with the unpruned traversal on tractable inputs. Only the cell count may differ.
- [x] **B5** Check interleaved TCP, UDP and ICMP, gaps, maximum endpoints and search limits.
- [x] **B6** Return no partial result on cancellation, invalid input or a budget one unit short.
- [x] **B7** Compare the EDGE-IN matrix from 128 through 1,024 rules with the baseline.
- [x] **B8** Retain the routing, forwarding, translation, tracking, approval and recovery regressions.
- [x] **C1** Require offline checks, all 453 named results in both full runs, five guest power cuts, independent review and main CI on the same revision.
