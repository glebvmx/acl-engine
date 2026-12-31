#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run from verify.sh after toolchain.sh has verified the compiler.
# A single directory argument checks the downloaded 0.0.4 package in isolation.
# --local checks the consumer against the two local checkouts only.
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

compile_consumer() (
    cd "$tmp/client"
    bazel --batch --ignore_all_rc_files --output_base="$cache" build "$@" \
        --repository_disable_download --incompatible_strict_action_env \
        --sandbox_default_allow_network=false \
        --jobs=8 --color=no --curses=no //:consumer
)
verify_consumer() (
    compile_consumer "$@"
    cd "$tmp/client"
    test -s bazel-bin/consumer.theorem
    cmp bazel-bin/consumer bazel-bin/consumer.verdict
    test ! -s bazel-bin/consumer.verdict.axioms
    actual=0
    bazel-bin/consumer || actual=$?
    test "$actual" = 70
)

use_core_client() {
    cp core-client/src/main.rt "$tmp/client/src/"
    cp core-client/proofs/* "$tmp/client/proofs/"
}

verify_rejections() {
    local log="$tmp/rejected.log" goal
    cat core-client/reject.antt >> "$tmp/client/proofs/Claims.antt"
    if compile_consumer "$@" > "$log" 2>&1; then exit 1; fi
    for goal in wrong_winner missing_region wrong_target false_cover; do
        grep -Fq "$goal" "$log" || { cut -c1-180 "$log" | tail -45; exit 1; }
    done
    use_core_client
    cp core-client/reject_mutation.rt "$tmp/client/src/main.rt"
    if compile_consumer "$@" > "$log" 2>&1; then exit 1; fi
    grep -Fq 'error: this is assigned while it is borrowed' "$log"
    grep -Fq 'prepare_mixed(&rules)' "$log"
    use_core_client
    echo "Rejected wrong winner, region, position, shortened prefix and borrowed mutation"
}

use_measure_client() {
    cp measure-client/src/main.rt "$tmp/client/src/"
    cp measure-client/proofs/* "$tmp/client/proofs/"
}

reject_measurements() {
    local log="$tmp/false-measurements.log" goal
    cat measure-client/reject.antt >> "$tmp/client/proofs/Claims.antt"
    if compile_consumer "$@" >"$log" 2>&1; then exit 1; fi
    for goal in wrong_unit swapped short_mask long_mask hidden_winner missing_cut invalid_suffix outside singleton missing_root; do
        grep -Fq "$goal =" "$log" || { cut -c1-180 "$log" | tail -65; exit 1; }
    done
    # Swapping unequal totals produces two distinct failed equalities.
    grep -Fq 'found 11 errors' "$log"
    use_measure_client
    echo 'Rejected false totals, masks, partitions, roots and invalid disabled rules'
}

verify_checkout() {
    # Exercise the published template exactly as a sibling client would use it.
    mkdir "$tmp/rattle"
    ln -s "$RATTLE_ROOT" "$tmp/rattle/rattle"
    ln -s "$PWD" "$tmp/rattle-acl-engine"
    cp examples/local.MODULE.bazel "$tmp/client/MODULE.bazel"
    verify_consumer
    use_core_client
    verify_consumer
    verify_rejections
    use_measure_client
    verify_consumer
    cp "$tmp/client/bazel-bin/consumer.verdict" "$tmp/measure.verdict"
    reject_measurements
    rm "$tmp/client/proofs/Claims.antt"
    cp wire/proofs/Lib.antt "$tmp/client/proofs/"
    cp wire/src/main.rt "$tmp/client/src/"
    echo 'Local checkout passed with both module overrides'
}

check_archive() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

verify_package() {
    local version=$1 pin=$2 integrity=$3 base=$4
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
    urls = ["$base/$archive"],
    integrity = "sha256-$integrity",
    strip_prefix = "rattle_net_acl-$version",
)
MODULE
    verify_consumer --override_module="rattle=$RATTLE_ROOT" --distdir="$dist"
    echo "Packaged rattle_net_acl $version passed the external consumer check"
}

if (( $# == 1 )) && [[ $1 == --local ]]; then
    verify_checkout
    exit 0
elif (( $# == 0 )); then
    verify_checkout
    verify_package 0.0.1 \
        fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431 \
        /XIKMye0zRNNMwz5IHSd4VDcW0Va3HDY/cL/GufsJDE= \
        https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/v0.0.1/dist
elif (( $# == 1 )); then
    dist=$(realpath "$1")
    cache="$tmp/output"
else
    exit 2
fi

if (( $# == 0 )); then
    # The client imports the public bounded model via its dependency alone.
    cp checks/proofs/Domain.antt "$tmp/client/proofs/"
    echo 'pub mod Domain' >> "$tmp/client/proofs/Lib.antt"
    verify_package 0.0.2 \
        8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805 \
        hzilhLIrkHfVnMvguMBPZ0gf5noUf6zX2PyIJ0xH+AU= \
        https://github.com/glebvmx/rattle-acl-engine/releases/download/v0.0.2

    # Exercise the working tree independently of the pinned package versions.
    mkdir "$tmp/library"
    cp -R BUILD.bazel MODULE.bazel src specs proofs LICENSE "$tmp/library/"
    cat >"$tmp/client/MODULE.bazel" <<'MODULE'
module(name = "acl_client")
bazel_dep(name = "rattle")
bazel_dep(name = "rattle_net_acl", version = "0.0.4")
local_path_override(module_name = "rattle_net_acl", path = "../library")
MODULE
    verify_consumer --override_module="rattle=$RATTLE_ROOT"
    echo 'Standalone Rattle module passed the external consumer check'
fi

if (( $# == 0 )); then
    # The IPv4-only client adds its own Domain module.
    rm "$tmp/client/proofs/Domain.antt"
    use_core_client
    verify_package 0.0.3 \
        c57d8b3afa9e30557e49ab9dfbb4a1b63fe3c9818393379f17535da0a685b341 \
        xX2LOvqeMFV+Saud+7Shtj/jyYGDkzefF1NdoKaFs0E= \
        https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/0ba36a73cd7c0f0c22d4180f1f53492029534204/dist
    verify_rejections --override_module="rattle=$RATTLE_ROOT" --distdir="$dist"
fi

# No sibling checkout, generated lockfile or Bazel output from the source run.
mv "$tmp/client" "$tmp/old-client"
mkdir -p "$tmp/client/src" "$tmp/client/proofs"
cp "$tmp/old-client/BUILD.bazel" "$tmp/client/"
use_measure_client
cache="$tmp/output"
verify_package 0.0.4 \
    4d4875b800f8d975b270fb20889f3802eb85678efed7080eeed56b20c7bd16a7 \
    TUh1uAD42XWycPsgiJ84AuuFZ47+1wgO7tVrIMe9Fqc= \
    https://raw.githubusercontent.com/glebvmx/rattle-acl-engine/65bc357cc43ad21d49d0a47014bc290b96112575/dist
if (( $# == 0 )); then
    cmp "$tmp/measure.verdict" "$tmp/client/bazel-bin/consumer.verdict"
    echo 'Core 0.0.4 checkout and package verdicts match'
fi
reject_measurements --override_module="rattle=$RATTLE_ROOT" --distdir="$dist"
