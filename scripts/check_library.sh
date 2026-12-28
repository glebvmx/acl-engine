#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from verify.sh after toolchain.sh has verified the compiler.
# A single directory argument checks the downloaded 0.0.2 package in isolation.
set -euo pipefail
: "${RATTLE_ROOT:?}" "${USE_BAZEL_VERSION:?}"
tmp=$(mktemp -d "$PWD/.work/library-XXXXXXXX")
cache="$PWD/.work/library-output"
test ! -L "$cache"
cleanup() {
    # A fresh Bazel output base contains read-only tree artifacts. Restore
    # directory write access only inside this run, without following symlinks.
    if [[ -d "$tmp/output" ]]; then
        find "$tmp/output" -type d ! -perm -u+w -exec chmod u+w -- {} +
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/client/src"
dist="$PWD/dist"
cp wire/src/main.rt "$tmp/client/src/main.rt"
cp -R wire/proofs "$tmp/client/"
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

check_archive() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

verify_package() {
    local version=$1 pin=$2 integrity=$3
    local archive="rattle_net_acl-$version.tar.gz"
    printf '%s  %s\n' "$pin" "$archive" | cmp - "$dist/$archive.sha256"
    check_archive "$pin" "$dist/$archive"
    cp "$dist/$archive" "$tmp/changed.tar.gz"
    printf 'changed' >> "$tmp/changed.tar.gz"
    if check_archive "$pin" "$tmp/changed.tar.gz"; then
        echo "Modified archive accepted" >&2
        exit 1
    fi
    echo "Modified archive rejected before building the consumer ($version)"
    cat >"$tmp/client/MODULE.bazel" <<MODULE
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "$version")
archive_override(
    module_name = "rattle_net_acl",
    urls = ["https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/v$version/dist/$archive"],
    integrity = "sha256-$integrity",
    strip_prefix = "rattle_net_acl-$version",
)
MODULE
    verify_consumer
    echo "Packaged rattle_net_acl $version passed the external consumer check"
}

if (( $# == 0 )); then
    verify_package 0.0.1 \
        fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431 \
        /XIKMye0zRNNMwz5IHSd4VDcW0Va3HDY/cL/GufsJDE=
elif (( $# == 1 )); then
    dist=$(realpath "$1")
    cache="$tmp/output"
else
    exit 2
fi

# The client imports the public bounded model via its dependency alone.
cp checks/proofs/Domain.antt "$tmp/client/proofs/"
echo 'pub mod Domain' >> "$tmp/client/proofs/Lib.antt"
verify_package 0.0.2 \
    8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805 \
    hzilhLIrkHfVnMvguMBPZ0gf5noUf6zX2PyIJ0xH+AU=
if (( $# )); then exit 0; fi

# Exercise the working tree independently of the pinned package versions.
mkdir "$tmp/library"
cp -R BUILD.bazel MODULE.bazel src specs proofs LICENSE "$tmp/library/"
cat >"$tmp/client/MODULE.bazel" <<'MODULE'
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.2")
local_path_override(module_name = "rattle_net_acl", path = "../library")
MODULE
verify_consumer
echo 'Standalone Rattle module passed the external consumer check'
