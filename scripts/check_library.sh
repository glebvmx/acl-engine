#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from verify.sh after toolchain.sh has verified the compiler.
set -euo pipefail
: "${RATTLE_ROOT:?}" "${USE_BAZEL_VERSION:?}"
tmp=$(mktemp -d "$PWD/.work/library-XXXXXXXX")
cache="$PWD/.work/library-output"
test ! -L "$cache"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/library" "$tmp/client/src"
cp -R BUILD.bazel MODULE.bazel src specs proofs LICENSE "$tmp/library/"
cp wire/src/main.rt "$tmp/client/src/main.rt"
cp -R wire/proofs "$tmp/client/"
cat >"$tmp/client/MODULE.bazel" <<'MODULE'
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
local_path_override(module_name = "rattle_net_acl", path = "../library")
MODULE
cat >"$tmp/client/BUILD.bazel" <<'BUILD'
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(name = "consumer", deps = ["@rattle_net_acl//:rattle_net_acl"])
BUILD
(
    cd "$tmp/client"
    bazel --batch --output_base="$cache" build --override_module="rattle=$RATTLE_ROOT" \
        --repository_disable_download --incompatible_strict_action_env --sandbox_default_allow_network=false \
        --jobs=8 --color=no --curses=no //:consumer
    test -s bazel-bin/consumer.theorem
    cmp bazel-bin/consumer bazel-bin/consumer.verdict
    test ! -s bazel-bin/consumer.verdict.axioms
    actual=0
    bazel-bin/consumer || actual=$?
    test "$actual" = 70
)
echo 'Standalone Rattle module passed the external consumer check'
