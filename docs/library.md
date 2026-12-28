# Using rattle_net_acl

The public target is `@rattle_net_acl//:rattle_net_acl`. It contains the [Rattle implementation](../src/lib.rt), [AnTT specification](../specs/Lib.antt) and [proofs](../proofs/Lib.antt). Its only Bazel module dependency is Rattle. The library takes packet fields and borrowed slices of rules. It does not open files, parse firewall commands, configure networking or call a service.

## Add the source dependency

Use a checkout pinned to a reviewed commit. The standalone source set consists of `BUILD.bazel`, `MODULE.bazel`, `src/`, `specs/`, `proofs/` and `LICENSE`. The repository also contains optional tools, examples, adapters and test fixtures. No registry publication or tagged release is assumed.

With the source set in a sibling directory named `library`, put these entries in the consumer’s `MODULE.bazel`.

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
local_path_override(module_name = "rattle_net_acl", path = "../library")
```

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

The example packs four classification decisions into exit code 70. The [standalone check](../scripts/check_library.sh) builds that consumer against just the source set, compares the executable to the checked verdict, and verifies the exit code. Both verification modes include this check.

## API

| Function | Use |
| --- | --- |
| `cidr_contains`, `port_in_range` | Test IPv4 prefix membership and closed port intervals. |
| `classify` | Validate and classify once. Inspect `valid`, `permit` and the optional original index. |
| `prepare` | Validate once and reuse a borrowed policy for multiple packets. |
| `Prepared.index` | Restrict repeated lookups by protocol and destination prefix. |
| `audit_packet` | Compare the previous policy and a candidate against operator constraints for one packet. |

See the [API guide](verification.md#api) for normalization, validity and first-match behavior. Whole-policy verification and kernel testing are separate tools. Applications can use the library without shipping them.
