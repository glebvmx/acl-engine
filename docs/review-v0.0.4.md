# Gateway readiness review for v0.0.4

[Checklist](roadmap-v0.0.4.md) · [Gateway guide](gateway.md) · [Previous review](review-v0.0.3.md)

This review covers [the tested implementation](https://github.com/glebvmx/rattle-acl-engine/commit/623c38bfbdeaab9bc8b0bbe215d2a30fe8aa74f7). The fixes apply to the repository's optional Go verifier. The standalone `rattle_net_acl` package and its two original archives are unchanged. No approval here authorizes installation on an external gateway.

## Findings

Three regression tests failed on [the earlier tree](https://github.com/glebvmx/rattle-acl-engine/commit/56bdb1d7c2d86b43fa3fd928c47fa28073c616d6). They now pass and are required by the [full suite](../scripts/verify.sh). These are runtime checks. The underlying AnTT proofs do not cover mutation of Go slices or resolution of process paths.

| Rechecked criterion | Change | Regression |
| --- | --- | --- |
| Group removal, v0.0.3 B2 | [Recommend](../control/removal.go) takes a private copy before validating the report and returns the same bytes. | Editing the proposed port before the call causes rejection. Editing it from a context callback during the final checks cannot change the returned bytes or their digest. Callers must still prevent concurrent writes. |
| Compiler identity, original 41 | [Live verification](../control/backend.go) requires an absolute toolchain root for verification and consumption. | Both modes report the compiler digest for an absolute path, including a symbolic link followed by a parent component. A relative path produces UNKNOWN without a grant. A failed consumption spends the existing grant, even after restoring the absolute root. This assumes a trusted, stable environment. |
| Hook order, original 26 | [Execution reports](../control/execution.go) own their hook paths. | Editing the last hook in one returned path leaves the next path, trace, FAIL status and drop verdict unchanged. |

See [the three tests](../control/integrity_test.go). The [gateway cases](../control/gateway_test.go) check narrowing, one permitted destination, a wider unauthorized subnet, equivalent prefix splits, required management traffic, isolation despite exceptions and rule order. Ten further cases cover five unsupported edits across both live modes. Each must return UNKNOWN with no approval.

## Reproduce the checks

Use the [pinned toolchain and prerequisites](verification.md#verify-locally) in a checkout with the original archive history. Run these commands in order from the repository root.

```sh
./scripts/verify.sh
ACL_REQUIRE_HISTORY=1 ./scripts/verify.sh --go
./scripts/verify.sh --netns
sha256sum -c .work/full-e2e.sha256 .work/e2e.sha256 .work/proofs.sha256
sed -n 's/^.*PARTITION_ROW //p' .work/control-go.log | cmp - docs/partition-memory.csv
```

The offline run passed 51 top-level tests. The Go and network runs each passed 59, including all seven network scenarios, 22 counter checks and five replay checks. The implementation run used the network mode first to prepare the wire executable, then the offline and Go modes. All three modes ran with the system Python interpreter blocked and recorded no attempts to invoke it. All [five negative controls](verification.md#verify-locally) failed as expected in both proof runs. Both original archives passed their history checks. The [shared classifier cases](../control/parity_test.go) ran with the prepared wire executable. Separate [traffic checks](../control/traffic_test.go) exercised TCP, UDP and ICMP in isolated namespaces. All three runs reproduced the [32 measurement rows](partition-memory.csv) byte for byte.

## Evidence integrity

The network run used the implementation changes on top of the preceding commit. The exact checked file contents were staged and committed after verification. The network receipt covered 144 input files, seven proof outputs and the Go log. An independent check removed one required PASS at a time from private copies of the successful log. It recomputed the outer manifest on each change. The intact control passed. A trace of the completeness check confirmed that each rejection occurred at the missing PASS. All 93 omissions were rejected, including all 27 counter and replay subcases. An inserted SKIP or FAIL also blocked acceptance. This tests detection of missing evidence. A file digest alone cannot authenticate a test runner or prove that a logged event happened.

| Recorded file | SHA-256 |
| --- | --- |
| Offline log | `945f011eb7cc2ff3a80d433ce9544b16fc2936019fb55d0abce4e2c0a51d75a6` |
| Go log | `b5851588c33273cf5f594eb9230177388c9204f8c80e83bfebd287360bcee5eb` |
| Input manifest | `c4766e9f470bc843a58bbb4d33b6021e569c25e5c8d7fb40ff5e1e8680904a8a` |
| Proof manifest | `458d000037c397452a4f01cc086383068b043e0b79ec5ce84ded85d0bfd831fc` |
| Network run Go log | `5eb90974b39b351c45091a2eac761cea610fdd1ead345a43a58535e9d2a7a422` |
| Full manifest | `e990f70bc3078af668a9d9d014922b519c4a1037ee317271babeec466ed69d1f` |

The review also identified a limit of the local receipt. A stable working tree can pass before a commit exists. Record the full manifest digest independently, review the exact index and check the published revision separately. To compare the receipt with a specific implementation commit on this tree, use Bash with the independently recorded values of `revision` and `receipt`. Run this after checking the three manifests above and confirm that the Git server reports that revision for the intended branch at acceptance.

```bash
set -euo pipefail
export LC_ALL=C
printf '%s  .work/full-e2e.sha256\n' "$receipt" | sha256sum -c -
git ls-tree -r --name-only "$revision" | sort | while IFS= read -r path; do
    hash=$(git cat-file blob "$revision:$path" | sha256sum)
    printf '%s  ./%s\n' "${hash%% *}" "$path"
done | cmp - .work/e2e.sha256
```

The valid receipt from the locally modified tree failed against the parent commit and matched the implementation commit after publication. This compares file names and contents. Check the commit tree and modes separately. Never infer a published SHA from a local log.

The digests describe the implementation run before this documentation update. Timings and log hashes can change on a repeat run. Compare the inputs, proof artifacts, required names and measured rows.

## Review and limits

An independent review of [the initial fix](https://github.com/glebvmx/rattle-acl-engine/commit/4b195ef74d2933e7d653398b8c4108030b3ecd87) found that an absolute path alone was insufficient. With a symlink followed by `..`, lexical cleaning could identify a different compiler from the one selected by the proof script. The regression reproduced the incorrect digest and successful consumption with a different file in both modes. The live verifier now resolves links before joining paths and passes that same resolved root to the proof process. Both modes refuse consumption after switching to the other compiler.

The second review confirmed that the symlink discrepancy was fixed. It also identified a separate issue in the [toolchain script](../scripts/toolchain.sh). A line break in a file name could change the interpretation of a checksum record. The script now hashes bytes from standard input. Both the shell and Go reject resolved paths containing a carriage return or newline. Tests covered direct paths and symlink targets, including a trailing newline. A deliberately wrong pin was rejected.

The final static review confirmed the path handling and compiler pin on the tested implementation. No substantial findings remained in the changed code. The runtime results above come from separate laboratory runs.

The [operator guide](gateway.md) lists outstanding platform checks. The laboratory tests provide evidence for the modeled IPv4 input and the isolated writer. They do not establish bidirectional management reachability, crash recovery, authenticated export or safe deployment on a multi-table gateway.
