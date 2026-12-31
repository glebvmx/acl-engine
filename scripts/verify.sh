#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# > 1 )) || [[ $# == 1 && $1 != --netns && $1 != --go && $1 != --local ]]; then
    echo "Usage: scripts/verify.sh [--netns|--go|--local]" >&2
    exit 2
fi
invalid_entry() { echo "Invalid verification workspace or lock ($1)" >&2; exit 73; }
[[ ! -L .work ]] || invalid_entry .work
mkdir -p .work
# A single writer owns the trusted workspace. Reject stale aliases and
# special files before opening a lock or redirecting a suite output.
valid_entry() {
    [[ ! -L $1 && -f $1 && -O $1 && $(stat -c %h -- "$1") == 1 ]]
}
check_entries() {
    local path
    for path in "$@"; do
        [[ ! -L $path && ! -e $path ]] || valid_entry "$path" || invalid_entry "$path"
    done
}
# The live Go verifier takes verify.lock itself. Serialize the full suite
# separately so another run cannot publish results during that handoff.
check_entries .work/e2e.lock
exec 8<>.work/e2e.lock
valid_entry .work/e2e.lock && [[ .work/e2e.lock -ef /proc/self/fd/8 ]] || invalid_entry .work/e2e.lock
flock -n 8 || { echo "Test suite is already running" >&2; exit 73; }
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS= GOENV=off
run_control() (
    cd control
    unset ACL_RECOVERY_ROLE
    go vet ./... || exit 1
    # The CLI and library both exercise the same exclusive proof workspace.
    # The serial control tests can take over 40 minutes on a shared host.
    # This package timeout leaves each proof's 90-second deadline intact.
    go test -p 1 -timeout=75m -count=1 -v "$@" ./...
)
require_guest() {
    ACL_QEMU=${ACL_QEMU:-$(command -v qemu-system-x86_64 || true)}
    if [[ $ACL_QEMU != /* || ! -x $ACL_QEMU || ! -f $ACL_QEMU ]]; then
        echo "Power-cut check requires an absolute ACL_QEMU or qemu-system-x86_64 in PATH" >&2
        exit 1
    fi
    export ACL_QEMU
}
# Verify the same host and guest results without replacing the full-suite log.
check_entries .work/verify.lock
if [[ ${1:-} == --go ]]; then
    require_guest
    go_log=$(mktemp .work/go-check-XXXXXXXX)
    trap 'rm -f -- "$go_log"' EXIT
    run_control 2>&1 | tee "$go_log"
    bash scripts/check-results.sh "$go_log"
    exit 0
fi
exec 9<>.work/verify.lock
valid_entry .work/verify.lock && [[ .work/verify.lock -ef /proc/self/fd/9 ]] || invalid_entry .work/verify.lock
flock -n 9 || { echo "Verification is already running" >&2; exit 73; }
if [[ ${1:-} == --netns ]]; then
    # Retire the old receipt even if another output fails preflight.
    check_entries .work/full-e2e.sha256
    rm -f -- .work/full-e2e.sha256
    check_entries .work/e2e.sha256
    rm -f -- .work/e2e.sha256
fi
if [[ ${1:-} != --local ]]; then
    check_entries .work/inputs.before .work/negative{,_index,_mutation,_network,_domain}.log
fi
if [[ ${1:-} == --netns ]]; then
    check_entries .work/{control-go.log,inputs.after,proofs.sha256,full-e2e.tmp}
    require_guest
fi
source scripts/toolchain.sh
if [[ ${1:-} == --local ]]; then
    bash scripts/check_library.sh --local
    exit 0
fi
inputs() {
    LC_ALL=C find . -mindepth 1 \( -path './.git' -o -path './.work' -o -path './bazel-*' -o -path './MODULE.bazel.lock' \) -prune -o -type f -print0 |
        LC_ALL=C sort -z | xargs -0 sha256sum
}
inputs >.work/inputs.before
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
bash scripts/check_library.sh

# Check false claims using a disposable consumer.
fixture=$(mktemp -d fixture_XXXXXXXX)
trap 'rm -r -- "$fixture"' EXIT
mkdir "$fixture/src" "$fixture/proofs"
cp wire/proofs/Lib.antt "$fixture/proofs/"
sed 's/check_acl/reject_acl/g' checks/BUILD.bazel > "$fixture/BUILD.bazel"
reject_false_contract() {
    local source_file=$1 log=$2
    cp "$source_file" "$fixture/src/main.rt"
    if build "//$fixture:reject_acl" > "$log" 2>&1; then
        echo "$source_file was accepted" >&2
        exit 1
    fi
    grep -q 'Checking the theorem of .*:reject_acl failed' "$log"
    grep -q 'goal returns, line .*result ≡ 1' "$log"
    grep -q 'found 1 error' "$log"
}
reject_false_contract scripts/reject.rt .work/negative.log
echo "False postcondition rejected"
reject_false_contract scripts/reject_index.rt .work/negative_index.log
echo "Suffix-relative winning index rejected"

# Reuse the consumer to check that validation cannot outlive a mutable edit.
cp scripts/reject_mutation.rt "$fixture/src/main.rt"
if build "//$fixture:reject_acl" > .work/negative_mutation.log 2>&1; then
    echo "Mutation of a borrowed ACL was accepted" >&2
    exit 1
fi
grep -Fq 'error: this is assigned while it is borrowed' .work/negative_mutation.log
grep -Fq 'rules[0].permit = true' .work/negative_mutation.log
grep -Fq 'prepare(&rules)' .work/negative_mutation.log
grep -Fq 'found 1 error' .work/negative_mutation.log
echo "Mutation of a borrowed ACL rejected"

# Use the same temporary package for a positive, executable scale check.
sed 's/check_acl/index_check/g' checks/BUILD.bazel > "$fixture/BUILD.bazel"
(cd control && ACL_FIXTURE_DIR="$fixture" go test -count=1 -run '^Test(FixtureSources|MixedCore|CoreWindows)$' .)
mv "$fixture/mixed.rt" "$fixture/src/main.rt"
build "//$fixture:index_check"
probe="bazel-bin/$fixture/index_check"
test -s "$probe.theorem"
cmp "$probe" "$probe.verdict"
test ! -s "$probe.verdict.axioms"
"$probe"
echo "Mixed Go/Rattle decisions, audit flags and 128 through 1024 rule lookups passed"
mv "$fixture/windows.rt" "$fixture/src/main.rt"
mv "$fixture/Windows.antt" "$fixture/proofs/"
echo 'pub mod Windows' >> "$fixture/proofs/Lib.antt"
build "//$fixture:index_check"
test -s "$probe.theorem"
cmp "$probe" "$probe.verdict"
test ! -s "$probe.verdict.axioms"
"$probe"
echo "72 Go/Rattle window decisions and nine AnTT measurement partitions passed"
cp wire/proofs/Lib.antt "$fixture/proofs/"
rm "$fixture/proofs/Windows.antt"
mv "$fixture/index.rt" "$fixture/src/main.rt"
echo 'pub mod Network' >> "$fixture/proofs/Lib.antt"
cp checks/proofs/Network.antt "$fixture/proofs/Network.antt"
cat "$fixture/network.antt" >> "$fixture/proofs/Network.antt"
build "//$fixture:index_check"
probe="bazel-bin/$fixture/index_check"
test -s "$probe.theorem"
cmp "$probe" "$probe.verdict"
test ! -s "$probe.verdict.axioms"
"$probe"
echo "Indexed EDGE-IN lookups passed"
echo "IPv6 prefix boundary goals passed"
echo 'pub false_boundary : prefix 6 0 (2 ^ 63) 65 ≡ true' >> "$fixture/proofs/Network.antt"
echo 'false_boundary = refl' >> "$fixture/proofs/Network.antt"
if build "//$fixture:index_check" > .work/negative_network.log 2>&1; then
    echo "False IPv6 boundary accepted" >&2
    exit 1
fi
grep -Fq 'Network.antt:' .work/negative_network.log
grep -Fq 'false_boundary' .work/negative_network.log
grep -Fq 'Path Bool false true' .work/negative_network.log
grep -Fq 'found 1 error' .work/negative_network.log
echo "False IPv6 boundary rejected"
sed -i '/^pub false_boundary/,$d' "$fixture/proofs/Network.antt"
echo 'pub mod Domain' >> "$fixture/proofs/Lib.antt"
cp checks/proofs/Domain.antt "$fixture/proofs/Domain.antt"
echo 'pub false_permit : (checked_classify outside (wide ∷ [])).permit ≡ true' >> "$fixture/proofs/Domain.antt"
echo 'false_permit = refl' >> "$fixture/proofs/Domain.antt"
if build "//$fixture:index_check" > .work/negative_domain.log 2>&1; then
    echo "Out-of-domain permit accepted" >&2
    exit 1
fi
grep -Fq 'Domain.antt:' .work/negative_domain.log
grep -Fq 'false_permit' .work/negative_domain.log
grep -Fq 'Path Bool false true' .work/negative_domain.log
grep -Fq 'found 1 error' .work/negative_domain.log
echo "Out-of-domain IPv4 permit rejected"
rm -r -- "$fixture"
trap - EXIT

flock -u 9
if [[ ${1:-} != --netns ]]; then
    run_control -skip '^Test(LiveApproval|BackendRoundtrip|SingleWriter|CounterApproval|NetworkModels|SplitForwarding|Traffic|LocalVerifier|EdgeRollbackAndBudget|RecoveryConsumer)$'
else
    ACL_REQUIRE_HISTORY=1 run_control 2>&1 | tee .work/control-go.log
    flock -n 9 || { echo "Verification workspace busy after Go checks" >&2; exit 73; }
    bash scripts/check-results.sh .work/control-go.log
    inputs >.work/inputs.after
    cmp .work/inputs.before .work/inputs.after
    sha256sum bazel-bin/rattle_net_acl.{contracts,theorem,typing} \
        bazel-bin/checks/check_acl{.theorem,.verdict} \
        bazel-bin/wire/wire_probe{.theorem,.verdict} >.work/proofs.sha256
    mv .work/inputs.after .work/e2e.sha256
    sha256sum .work/e2e.sha256 .work/proofs.sha256 .work/control-go.log >.work/full-e2e.tmp
    mv .work/full-e2e.tmp .work/full-e2e.sha256
fi
