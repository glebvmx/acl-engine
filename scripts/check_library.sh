#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from verify.sh after toolchain.sh has verified the compiler.
set -euo pipefail
: "${RATTLE_ROOT:?}" "${USE_BAZEL_VERSION:?}"
tmp=$(mktemp -d "$PWD/.work/library-XXXXXXXX")
cache="$PWD/.work/library-output"
test ! -L "$cache"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/client/src"
dist="$PWD/dist"
archive=rattle_net_acl-0.0.1.tar.gz
pin=fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431
check_archive() {
    printf '%s  %s\n' "$pin" "$1" | sha256sum --check --status
}
printf '%s  %s\n' "$pin" "$archive" | cmp - "$dist/$archive.sha256"
check_archive "$dist/$archive"
cp "$dist/$archive" "$tmp/changed.tar.gz"
printf 'changed' >> "$tmp/changed.tar.gz"
if check_archive "$tmp/changed.tar.gz"; then
    echo "Modified archive accepted" >&2
    exit 1
fi
echo "Modified archive rejected before building the consumer"
cp wire/src/main.rt "$tmp/client/src/main.rt"
cp -R wire/proofs "$tmp/client/"
cat >"$tmp/client/MODULE.bazel" <<'MODULE'
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/v0.0.1/dist/rattle_net_acl-0.0.1.tar.gz"],
    integrity = "sha256-/XIKMye0zRNNMwz5IHSd4VDcW0Va3HDY/cL/GufsJDE=",
    strip_prefix = "rattle_net_acl-0.0.1",
)
MODULE
cat >"$tmp/client/BUILD.bazel" <<'BUILD'
load("@rattle//bazel:rules.bzl", "rattle_binary")
rattle_binary(name = "consumer", deps = ["@rattle_net_acl//:rattle_net_acl"])
BUILD
verify_consumer() (
    cd "$tmp/client"
    bazel --batch --output_base="$cache" build --override_module="rattle=$RATTLE_ROOT" \
        --distdir="$dist" --repository_disable_download --incompatible_strict_action_env \
        --sandbox_default_allow_network=false \
        --jobs=8 --color=no --curses=no //:consumer
    test -s bazel-bin/consumer.theorem
    cmp bazel-bin/consumer bazel-bin/consumer.verdict
    test ! -s bazel-bin/consumer.verdict.axioms
    actual=0
    bazel-bin/consumer || actual=$?
    test "$actual" = 70
)
verify_consumer
echo "Packaged rattle_net_acl 0.0.1 passed the external consumer check"

# Exercise the working tree independently so changes to the next version
# are covered even when the published archive is unchanged.
mkdir "$tmp/library"
cp -R BUILD.bazel MODULE.bazel src specs proofs LICENSE "$tmp/library/"
cat >"$tmp/client/MODULE.bazel" <<'MODULE'
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.1")
local_path_override(module_name = "rattle_net_acl", path = "../library")
MODULE
verify_consumer
echo 'Standalone Rattle module passed the external consumer check'
