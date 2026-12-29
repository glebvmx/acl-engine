#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
if (( $# > 1 )) || [[ $# == 1 && $1 != --netns && $1 != --go && $1 != --local ]]; then
    echo "Usage: scripts/verify.sh [--netns|--go|--local]" >&2
    exit 2
fi
mkdir -p .work
# The live Go verifier takes verify.lock itself. Serialize the full suite
# separately so another run cannot publish results during that handoff.
exec 8>.work/e2e.lock
flock -n 8 || { echo "Test suite is already running" >&2; exit 73; }
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS= GOENV=off
run_control() (
    cd control
    unset ACL_RECOVERY_ROLE
    go vet ./...
    # The CLI and library both exercise the same exclusive proof workspace.
    # The serial proof and guest tests can exceed Go's 10-minute package limit.
    go test -p 1 -timeout=20m -count=1 -v "$@" ./...
)
# The Go-only entry point never produces a full-suite receipt.
if [[ ${1:-} == --go ]]; then
    run_control
    exit 0
fi
exec 9>.work/verify.lock
flock -n 9 || { echo "Verification is already running" >&2; exit 73; }
if [[ ${1:-} == --netns ]]; then
    rm -f -- .work/full-e2e.sha256 .work/e2e.sha256
    ACL_QEMU=${ACL_QEMU:-$(command -v qemu-system-x86_64 || true)}
    if [[ $ACL_QEMU != /* || ! -x $ACL_QEMU || ! -f $ACL_QEMU ]]; then
        echo "Power-cut check requires an absolute ACL_QEMU or qemu-system-x86_64 in PATH" >&2
        exit 1
    fi
    export ACL_QEMU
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
(cd control && ACL_FIXTURE_DIR="$fixture" go test -count=1 -run '^TestFixtureSources$' .)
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
    if grep -qE -- '--- (SKIP|FAIL):' .work/control-go.log; then
        echo "Incomplete test suite" >&2
        exit 1
    fi
    for test in TestLocalVerifier TestEdgeRollbackAndBudget TestTraffic TestCheckedEquivalence \
        TestIndependentBinding TestBudgetsAndReplay TestDiagnosticCLI TestProofExamples \
        TestCertificateBinding TestCertificateBoundaries TestFullSizeEquivalence TestEdgeRefutation \
        TestShadowCertificates TestSmallEnumeration TestStrictReadback TestLiveApproval TestBackendRoundtrip \
        TestProfileCoverage TestExecutionTrace TestTrackingViews TestNATChoices TestRouteSelection \
        TestNetworkModels TestReleaseArchives TestFixtureSources TestFixedModelLimits TestReorderedBatchAndEndpoints \
        TestRejectBadInput TestCountsAndShadowing TestHookVisibility TestExecutionValidation \
        TestExportEdge TestKernelChild TestProfileBoundary TestRouteValidation TestNATValidation \
        TestRejectReports TestRejectRehashedBatches TestInputDeadline TestCancelBuild TestStale TestBatchProjection \
        TestLookupCosts TestSingleWriter TestCounterMask TestCounterApproval TestBatchRemoval \
        TestRemovalInputs TestRemovalBinding TestChainedReplay TestReplayCLI TestRemovalCLI \
        TestPartitionStorage TestPartitionMatrix TestSharedClassifier \
        TestRecommendationSnapshot TestCompilerProvenance TestExecutionReportOwnership TestGatewayBoundary \
        TestEngineSnapshot TestEngineBoundary TestEngineCLI TestRecheckCLI TestReadbackFence TestMeasuredChanges \
        TestReadbackJournal TestMeasuredRecheck TestRecheckDrift TestForwarding TestForwardingLimits \
        TestProfileLowering TestSplitForwarding TestRecoveryConsumer; do
        grep -q "^--- PASS: $test (" .work/control-go.log || { echo "Missing PASS for $test" >&2; exit 1; }
    done
    for test in after-sync before-readback after-readback power-cut \
        power-cut/after-sync power-cut/before-readback power-cut/after-readback; do
        grep -qE "^ +--- PASS: TestRecoveryConsumer/$test [(]" .work/control-go.log || {
            echo "Missing PASS for TestRecoveryConsumer/$test" >&2
            exit 1
        }
    done
    for test in profile execution tracking dnat42000 dnat42001 routing forwarding wire; do
        grep -q "^    --- PASS: TestNetworkModels/$test (" .work/control-go.log || {
            echo "Missing PASS for TestNetworkModels/$test" >&2
            exit 1
        }
    done
    for test in missing duplicate negative fractional overflow packets_reset bytes_decrease handle order \
        predicate verdict table metadata format generation namespace namespace_missing current candidate operator proof v1; do
        grep -q "^    --- PASS: TestCounterApproval/$test (" .work/control-go.log || {
            echo "Missing PASS for TestCounterApproval/$test" >&2
            exit 1
        }
    done
    for test in verify-PASS verify-FAIL profile-PASS profile-FAIL execution-FAIL execution-MATCH tracking-PASS tracking-FAIL translation-PASS translation-FAIL routing-PASS routing-FAIL forwarding-PASS forwarding-FAIL; do
        grep -q "^    --- PASS: TestRecheckCLI/$test (" .work/control-go.log || {
            echo "Missing PASS for TestRecheckCLI/$test" >&2
            exit 1
        }
    done
    for test in different_valid_packet missing_coverage_sha256 missing_network_sha256 missing_interfaces_sha256 missing_profile_sha256; do
        grep -q "^    --- PASS: TestReplayCLI/$test (" .work/control-go.log || {
            echo "Missing PASS for TestReplayCLI/$test" >&2
            exit 1
        }
    done
    grep -qx PASS .work/control-go.log
    inputs >.work/inputs.after
    cmp .work/inputs.before .work/inputs.after
    sha256sum bazel-bin/rattle_net_acl.{contracts,theorem,typing} \
        bazel-bin/checks/check_acl{.theorem,.verdict} \
        bazel-bin/wire/wire_probe{.theorem,.verdict} >.work/proofs.sha256
    mv .work/inputs.after .work/e2e.sha256
    sha256sum .work/e2e.sha256 .work/proofs.sha256 .work/control-go.log >.work/full-e2e.tmp
    mv .work/full-e2e.tmp .work/full-e2e.sha256
fi
