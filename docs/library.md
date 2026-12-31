# Using the rattle_net_acl core

This guide covers the standalone classification library. For the complete Rattle ACL Engine checkout, see the [Go API and CLI](go.md).

The public target is `@rattle_net_acl//:rattle_net_acl`. It contains the [Rattle implementation](../src/lib.rt), [AnTT specification](../specs/Lib.antt) and [proofs](../proofs/Lib.antt). Its only Bazel module dependency is Rattle. The library takes packet fields and borrowed slices of rules. It does not open files, parse firewall commands, configure networking or call a service.

## Install version 0.0.4

Use the [pinned compiler](verification.md#verify-locally) with this root module override. Check the [archive](../dist/rattle_net_acl-0.0.4.tar.gz) against SHA-256 `4d4875b800f8d975b270fb20889f3802eb85678efed7080eeed56b20c7bd16a7`.

```starlark
bazel_dep(name = "rattle_net_acl", version = "0.0.4")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/65bc357cc43ad21d49d0a47014bc290b96112575/dist/rattle_net_acl-0.0.4.tar.gz"],
    integrity = "sha256-TUh1uAD42XWycPsgiJ84AuuFZ47+1wgO7tVrIMe9Fqc=",
    strip_prefix = "rattle_net_acl-0.0.4",
)
```

Copy the [measurement client](../measure-client) with its `src` and `proofs` directories. Set its BUILD dependency to `@rattle_net_acl//:rattle_net_acl`. For a single header, call `classify_slots` or `audit_slots` with borrowed slices of `Slot { enabled, predicate }`. Disabled rows still occupy positions and must be valid. Check `valid` before reading the decision.

For counts, import `Rattle.rattle_net_acl.specs.Mixed` in AnTT. Supply `policy current candidate exceptions management forbidden`, two triples of trees (TCP, UDP, control) and two records of eight natural numbers. See the [field order and proof obligations](core-v0.0.4.md#certificate) and [complete claims](../measure-client/proofs/Claims.antt).

## Install version 0.0.3

Engine 0.0.18 uses this [source archive](../dist/rattle_net_acl-0.0.3.tar.gz) from Git. The [compiler pin](verification.md#verify-locally) is unchanged. The archive has SHA-256 `c57d8b3afa9e30557e49ab9dfbb4a1b63fe3c9818393379f17535da0a685b341`. Verify it with the [checksum](../dist/rattle_net_acl-0.0.3.tar.gz.sha256) before use.

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.3")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/0ba36a73cd7c0f0c22d4180f1f53492029534204/dist/rattle_net_acl-0.0.3.tar.gz"],
    integrity = "sha256-xX2LOvqeMFV+Saud+7Shtj/jyYGDkzefF1NdoKaFs0E=",
    strip_prefix = "rattle_net_acl-0.0.3",
)
```

The [mixed client](../core-client/src/main.rt) uses the same public target as the IPv4 example. Copy both its `src` and `proofs` directories. The [qualification notes](core-v0.0.3.md) describe the package inputs and checks. Version `v0.0.3` in the tag list identifies an earlier Engine release.

## Install version 0.0.2

Pin the [standalone release asset](https://github.com/glebvmx/rattle-acl-engine/releases/download/v0.0.2/rattle_net_acl-0.0.2.tar.gz) in the root module's `MODULE.bazel`. Supply the [pinned Rattle toolchain](verification.md#verify-locally) separately. The asset matches the [archive in Git](../dist/rattle_net_acl-0.0.2.tar.gz). Engine versions [0.0.3](release-v0.0.3.md), [0.0.4](release-v0.0.4.md) and [0.0.5](release-v0.0.5.md) use this core.

```starlark
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.2")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://github.com/glebvmx/rattle-acl-engine/releases/download/v0.0.2/rattle_net_acl-0.0.2.tar.gz"],
    integrity = "sha256-hzilhLIrkHfVnMvguMBPZ0gf5noUf6zX2PyIJ0xH+AU=",
    strip_prefix = "rattle_net_acl-0.0.2",
)
```

The archive SHA-256 is `8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805`. See the [source commit](https://github.com/glebvmx/rattle-acl-engine/commit/3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d) and [release notes](release-v0.0.2.md). To verify a manual download, place the [checksum](../dist/rattle_net_acl-0.0.2.tar.gz.sha256) beside the archive and run `sha256sum -c rattle_net_acl-0.0.2.tar.gz.sha256` there.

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

Set `RATTLE_ROOT` as in [Verify locally](verification.md#verify-locally) and run `./scripts/verify.sh --local` from the engine root. It builds a temporary client with both dependencies on disk, downloads disabled and the toolchain pin checked. It leaves the full-suite receipt untouched.

To use the same [module template](../examples/local.MODULE.bazel) in a new project, start in the directory containing the two checkouts `rattle-acl-engine/` and `rattle/`. The Rattle module lives in `rattle/rattle/`. Use a fresh client directory.

```sh
mkdir acl_client
cp rattle-acl-engine/examples/local.MODULE.bazel acl_client/MODULE.bazel
cp -R rattle-acl-engine/wire/src rattle-acl-engine/wire/proofs acl_client/
cd acl_client
```

For an existing client, copy the two `bazel_dep` and two `local_path_override` declarations into its root module. Adjust the paths relative to that file. Remove any other override for the same dependency. Local overrides use the checkout contents, including uncommitted edits. Use the archive above for a digest-pinned dependency.

## Build the consumer

Add the public target to the consumer’s `BUILD.bazel`.

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(
    name = "consumer",
    deps = ["@rattle_net_acl//:rattle_net_acl"],
)
```

Use the [example program](../wire/src/main.rt) as `src/main.rt` and its [proof module](../wire/proofs/Lib.antt) as `proofs/Lib.antt`. The local setup above already copied them. With the [pinned compiler and Bazel version](verification.md#verify-locally), run the following from the client directory for the local setup.

```sh
bazel build --repository_disable_download //:consumer && (
    status=0
    bazel-bin/consumer || status=$?
    test "$status" = 70
)
```

For the archive examples, supply the Rattle checkout on the command line.

```sh
bazel build --override_module="rattle=$RATTLE_ROOT" //:consumer
```

The IPv4 example packs four UDP decisions into exit code 70. The [consumer checks](../scripts/check_library.sh) exercise the three historical archives and compare the measurement client against the checkout and pinned 0.0.4 package. All clients must match their checked verdicts, have no verdict axioms and exit with 70.

## API

### Mixed policies

Use `Header` and `Predicate` with family 4 or 6 and unsigned 128-bit addresses in network order. IPv4 uses the low 32 bits. Prefixes range from zero to the family width. Host bits are ignored. Only TCP, UDP, ICMP for IPv4 and ICMPv6 for IPv6 are supported. Control packets carry two zero ports and control rules use both full port ranges. Set `fragment` for any fragment header, including atomic IPv6 fragments. Such packets are rejected.

* `mixed_classify` validates the whole policy. Invalid input has `valid=false`, no permit and no index. Valid implicit deny has no index. A matching deny retains its zero-based position.
* `prepare_mixed` borrows the slice. Call `classify` on the prepared result or on its `index(family, protocol, destination, prefix)`. A miss or unusable hint scans from zero. Each path validates the packet.
* `mixed_audit` takes the packet and current, proposed, exception, management and forbidden lists. Inspect both decisions and all three independent flags. `change` returns `UNCHANGED`, `ADDED`, `REMOVED`, `NEW_WINNER` or `INVALID`. A winner is identified by position within its own input. A rule edit at the same index with the same decision does not change this result.
* Direct AnTT clients can import `PacketSets` and `Shadow` from `Rattle.rattle_net_acl.specs`. See the [checked examples](../core-client/proofs/Claims.antt). Certificate search and JSON decoding remain with the caller.

### IPv4 API

| Function | Use |
| --- | --- |
| `cidr_contains`, `port_in_range` | Test IPv4 prefix membership and closed port intervals. |
| `valid_packet`, `valid_rule`, `valid_policy` | Check normalization and supported fields. A malformed suffix invalidates the whole list. |
| `classify` | Validate and classify once. Inspect `valid`, `permit` and the optional original index. |
| `prepare` | Validate once and reuse a borrowed policy for multiple packets. |
| `Prepared.index` | Restrict repeated lookups by protocol and destination prefix. |
| `audit_packet` | Compare the previous policy and a candidate against operator constraints for one packet. |

`Packet` holds two IPv4 addresses, protocol and two ports. `Rule` adds two prefix lengths, inclusive low and high endpoints for each port, and a permit bit. Use the public constants `TCP`, `UDP` and `ICMP`. The [packet model](verification.md#packet-model) specifies byte order and ICMP encoding. The library expects the caller to reject fragments and unsupported headers before building these records.

`Prepared.is_valid()` reports whole-list validity. Both `Prepared.classify` and `Indexed.classify` return the same `Decision` as the linear path. `Indexed.offset()` describes a possible skip. For `Audit`, the fields `previous` and `candidate` are full decisions. The [flag definitions](verification.md#api) cover exceptions, management and isolation.

See the [API guide](verification.md#api) for normalization, validity and first-match behavior. Whole-policy verification and kernel testing are separate tools. Applications can use the library without shipping them.

Read the entire decision. A valid permit or explicit deny carries the original zero-based rule index. A valid deny without an index is the implicit default. Discard an invalid result, even if all violation flags are clear. For `audit_packet`, inspect `valid` first, then the previous and candidate decisions and all three violation flags. A valid violation supplies a packet witness. A clean packet says nothing about other packets.

## AnTT records in 0.0.2

Use [`checked_classify` and `checked_audit`](../specs/Lib.antt) when constructing records directly over natural numbers. They reject oversized values before evaluating any permit. An invalid operator ACL invalidates the audit. Use `ipv4_packet_ok`, `ipv4_rule_ok` and `ipv4_policy_ok` to check widths and normalization together. The width predicates alone describe representability, so a prefix of 33 fits in a byte but is invalid for IPv4.

The low-level `packet_ok`, `rule_ok`, `policy_ok`, `classify` and `audit` assume the widths of the Rattle types. `first` and `matches` also assume validated data. Use `classify_agrees` and `audit_agrees` to transfer results on representable values, including malformed policies. The [Rattle contracts](../src/lib.rt) check both interpretations. `ipv4_valid` and `ipv4_domain` connect the boolean validator to the packet domain used by [coverage](../specs/Coverage.antt).

The [external consumer](../wire/src/main.rt) checks the full decision for linear, prepared and indexed lookups before running the UDP probe. An offset measures a possible skip on a hit. Even when a /33 hint stores a nonzero offset, a miss starts at rule zero.
