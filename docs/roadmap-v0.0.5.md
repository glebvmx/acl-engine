# Engine 0.0.5 verification roadmap

[Main roadmap](../ROADMAP.md) · [Evidence and limits](review-v0.0.5.md) · [Previous checklist](roadmap-v0.0.4.md)

These checks cover the [Engine 0.0.5 sources](release-v0.0.5.md). A tick identifies an implemented check. Acceptance of any revision still requires the evidence in E3, including the [CI run for that commit](https://github.com/glebvmx/rattle-acl-engine/actions/workflows/ci.yml). This checklist does not issue an approval or publish a package.

- [x] **A1** Bind each rejected output to a selected route and its packet context. Reject aligned off-path substitutions.
- [x] **A2** Require every named test result in the full run. Reject omissions, skips and failures even after log rehashing.
- [x] **A3** Refuse an unreadable or oversized recovery checkpoint before submitting the transaction.
- [x] **B1** Identify all three IPv4 proof models, both proof terms and the input bytes in versioned PASS and FAIL reports.
- [x] **B2** Reproduce equivalence, single shadow and batch removal reports. Reject altered indices, witnesses, mappings and input drift.
- [x] **B3** Exercise failed persistence and interrupted rollback with independent readback and service probes.
- [x] **C1** Check all eight IPv4 counts against direct enumeration and prove volume conservation at valid cuts and across the tree.
- [x] **C2** Check every original shadow position under one budget. Reject incomplete or inconsistent classifications.
- [x] **C3** Bind profile proofs to the bytes of all three documents on both verdicts.
- [x] **D1** Check hook visibility and compare input, output and forward traces and counters for both address families.
- [x] **D2** Prove and replay one rejection per tracking view. Reject changed views and distinguish model coverage from kernel observations.
- [x] **D3** Check reverse tuple collisions, mapping limits, proof exhaustion and both asymmetric forwarding branches.
- [x] **E1** Tie the selected route to its original row, metric, prefix and outputs across fallback and generation changes.
- [x] **E2** Include core proofs and compiler identity in both live approvals. Compare winning indices and explicit and implicit deny events.
- [x] **E3** Require offline, Go, guest and isolated network checks, immutable core archives, independent review and CI at the published revision.
