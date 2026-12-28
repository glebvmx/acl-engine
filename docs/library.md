# Using rattle_net_acl

The public target is `@rattle_net_acl//:rattle_net_acl`. It contains the [Rattle implementation](../src/lib.rt), [AnTT specification](../specs/Lib.antt) and [proofs](../proofs/Lib.antt). Its only Bazel module dependency is Rattle. The library takes packet fields and borrowed slices of rules. It does not open files, parse firewall commands, configure networking or call a service.

## Install version 0.0.1

Use this dependency in the root module's `MODULE.bazel`. The checksum pins the [standalone source archive](../dist/rattle_net_acl-0.0.1.tar.gz). Supply the [Rattle toolchain](verification.md#verify-locally) separately.

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/v0.0.1/dist/rattle_net_acl-0.0.1.tar.gz"],
    integrity = "sha256-/XIKMye0zRNNMwz5IHSd4VDcW0Va3HDY/cL/GufsJDE=",
    strip_prefix = "rattle_net_acl-0.0.1",
)
```

The package contains only `BUILD.bazel`, `MODULE.bazel`, `src/`, `specs/`, `proofs/` and `LICENSE`. The source files come from [commit bffc0ee](https://github.com/glebvmx/rattle-acl-engine/commit/bffc0ee6dc6ca6620b93f4eabcf16099140f09e2). GitHub's automatic source downloads include the entire repository.

To check a manual download, place the archive and its [SHA-256 file](../dist/rattle_net_acl-0.0.1.tar.gz.sha256) in the same directory and run `sha256sum -c rattle_net_acl-0.0.1.tar.gz.sha256`. The pinned digest is `fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431`.

## Use a local checkout

For local development, put the source set in a sibling directory named `library` and use this alternative `MODULE.bazel` configuration.

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
local_path_override(module_name = "rattle_net_acl", path = "../library")
```

## Build the consumer

Add the public target to the consumer’s `BUILD.bazel`.

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(
    name = "consumer",
    deps = ["@rattle_net_acl//:rattle_net_acl"],
)
```

Use the [example program](../wire/src/main.rt) as `src/main.rt` and its [proof module](../wire/proofs/Lib.antt) as `proofs/Lib.antt`. With the [pinned compiler and Bazel version](verification.md#verify-locally), build the consumer.

```sh
bazel build --override_module="rattle=$RATTLE_ROOT" //:consumer
```

The example packs four classification decisions into exit code 70. The [standalone check](../scripts/check_library.sh) rejects a changed archive, then builds this consumer against the pinned package and the current source tree separately. Each build must match its checked verdict and produce the expected exit code. Repository verification uses the local `dist/` directory with Bazel downloads disabled.

## API

| Function | Use |
| --- | --- |
| `cidr_contains`, `port_in_range` | Test IPv4 prefix membership and closed port intervals. |
| `classify` | Validate and classify once. Inspect `valid`, `permit` and the optional original index. |
| `prepare` | Validate once and reuse a borrowed policy for multiple packets. |
| `Prepared.index` | Restrict repeated lookups by protocol and destination prefix. |
| `audit_packet` | Compare the previous policy and a candidate against operator constraints for one packet. |

See the [API guide](verification.md#api) for normalization, validity and first-match behavior. Whole-policy verification and kernel testing are separate tools. Applications can use the library without shipping them.
