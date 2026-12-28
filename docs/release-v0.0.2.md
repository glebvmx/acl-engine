# rattle_net_acl 0.0.2

This patch adds bounded IPv4 entry points to the standalone AnTT specification. The Rattle API, the public Bazel target and the single dependency on Rattle stay unchanged. The executable lookup algorithm is unchanged.

## What changed

- For mathematical records use `checked_classify` and `checked_audit`. The [public model](../specs/Lib.antt) checks field widths and rejects malformed data. The low-level helpers remain available for already bounded inputs.
- New contracts tie classification and packet audits to both the original and checked models. The coverage theorem uses the same IPv4 domain. The [regression proofs](../checks/proofs/Domain.antt) include the oversized permit from the [0.0.1 review](review-v0.0.1.md).
- The [consumer](../wire/src/main.rt) checks complete decisions, index fallback and invalid audits. It still runs with the [0.0.1 archive](library.md#install-version-001).

A packet witness can refute a change. Authorizing an entire policy requires the separate [verification tools](verification.md). The optional Go and Linux adapters are outside this source package.

## Package and verification

[Install 0.0.2](library.md#install-version-002) · [Archive](../dist/rattle_net_acl-0.0.2.tar.gz) · [Checksum](../dist/rattle_net_acl-0.0.2.tar.gz.sha256) · [Source commit](https://github.com/glebvmx/rattle-acl-engine/commit/3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d)

SHA-256 of the eight-file source archive is `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`. The changed inputs are `MODULE.bazel`, `src/lib.rt`, `specs/Lib.antt` and `proofs/Invariants.antt`. GitHub's generated full-repository downloads have different contents.

From the current main branch containing both archive source commits, verify the original bytes and compare the package with Git. Run the final command in a Linux environment with the [pinned toolchain](verification.md#verify-locally) and disposable namespaces.

```sh
(cd dist && sha256sum -c rattle_net_acl-0.0.2.tar.gz.sha256)
(cd control && ACL_REQUIRE_HISTORY=1 go test -count=1 -v -run '^TestReleaseArchives$' .)
scripts/verify.sh --netns
```

## Post-release check

See the [audit of the release and current checkout](review-v0.0.2.md) for proof boundaries, benchmark coverage and open questions.

The [release commit](https://github.com/glebvmx/rattle-acl-engine/commit/8571cbb0d3f9254f6b9aed574e92b6fe5546c5b0) passed the full suite, including 67 Python tests, eight Go tests, proof checks, both pinned archives and isolated rollback. A fresh external client imported the tagged download, passed the bounded proofs and returned 70.

For a separate download check, place the archive and checksum in one directory and run the following from the current checkout. This uses a fresh Bazel output directory. The helper on the original release tag can report an error removing read-only Bazel directories after a successful build. The updated helper restores write access to its temporary directories before cleanup. The library archive is unchanged.

```sh
(
  set -euo pipefail
  mkdir -p .work
  source scripts/toolchain.sh
  bash scripts/check_library.sh "$DOWNLOAD_DIR"
)
```
