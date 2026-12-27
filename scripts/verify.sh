#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# > 1 )) || [[ $# == 1 && $1 != --netns ]]; then
    echo "Usage: scripts/verify.sh [--netns]" >&2
    exit 2
fi
source scripts/toolchain.sh
mkdir -p .work
exec 9>.work/verify.lock
flock -n 9 || { echo "Verification is already running" >&2; exit 73; }
inputs() {
    LC_ALL=C find . -mindepth 1 \( -path './.git' -o -path './.work' -o -path './bazel-*' -o -path './MODULE.bazel.lock' \) -prune -o -type f -print0 |
        LC_ALL=C sort -z | xargs -0 sha256sum
}
inputs >.work/inputs.before
if [[ ${1:-} == --netns ]]; then
    rm -f -- .work/e2e.sha256
fi
build //:rattle_net_acl //checks:check_acl //wire:wire_probe
for part in contracts theorem typing; do
    test -s "bazel-bin/rattle_net_acl.$part"
done
for app in checks/check_acl wire/wire_probe; do
    test -s "bazel-bin/$app.theorem"
    cmp "bazel-bin/$app" "bazel-bin/$app.verdict"
    test ! -s "bazel-bin/$app.verdict.axioms"
done
bazel-bin/checks/check_acl
echo "Classification fixtures passed"

# Compile a deliberately false postcondition in a disposable consumer.
negative=$(mktemp -d negative_XXXXXXXX)
trap 'rm -r -- "$negative"' EXIT
mkdir "$negative/src" "$negative/proofs"
cp scripts/reject.rt "$negative/src/main.rt"
cp wire/proofs/Lib.antt "$negative/proofs/"
sed 's/check_acl/reject_acl/g' checks/BUILD.bazel > "$negative/BUILD.bazel"
if build "//$negative:reject_acl" > .work/negative.log 2>&1; then
    echo "False postcondition was accepted" >&2
    exit 1
fi
grep -q 'Checking the theorem of .*:reject_acl failed' .work/negative.log
grep -q 'goal returns, line .*result ≡ 1' .work/negative.log
grep -q 'found 1 error' .work/negative.log
echo "False postcondition rejected"

# Reuse the consumer to check that validation cannot outlive a mutable edit.
cp scripts/reject_mutation.rt "$negative/src/main.rt"
if build "//$negative:reject_acl" > .work/negative_mutation.log 2>&1; then
    echo "Mutation of a borrowed ACL was accepted" >&2
    exit 1
fi
grep -Fq 'error: this is assigned while it is borrowed' .work/negative_mutation.log
grep -Fq 'rules[0].permit = true' .work/negative_mutation.log
grep -Fq 'prepare(&rules)' .work/negative_mutation.log
grep -Fq 'found 1 error' .work/negative_mutation.log
echo "Mutation of a borrowed ACL rejected"
rm -r -- "$negative"
trap - EXIT

python3 -BEs scripts/test_certificates.py -v

if [[ ${1:-} == --netns ]]; then
    python3 -BEs scripts/test_acl_diff.py -v
    unshare --user --map-root-user --net -- python3 -I scripts/netns.py "$(readlink /proc/self/ns/net)"
    inputs >.work/inputs.after
    cmp .work/inputs.before .work/inputs.after
    sha256sum bazel-bin/rattle_net_acl.{contracts,theorem,typing} \
        bazel-bin/checks/check_acl{.theorem,.verdict} \
        bazel-bin/wire/wire_probe{.theorem,.verdict} >.work/proofs.sha256
    mv .work/inputs.after .work/e2e.sha256
fi
