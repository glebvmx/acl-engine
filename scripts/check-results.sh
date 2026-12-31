#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
list=scripts/required-tests.txt
test_names() { sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' "$@"; }
cli=$(test_names control/cmd/acl/*_test.go)
check() { awk -v cli="$cli" -f scripts/check-results.awk "$list" "$1"; }
# Refuse a top-level omission even if both the log and the list lose it.
sort -cu "$list"
diff -u <({ test_names control/*_test.go; printf '%s\n' "$cli"; } | sort) <(grep -v / "$list")
if [[ $# != 1 ]]; then echo "Expected one full test log or --self-test" >&2; exit 2; fi
if [[ $1 != --self-test ]]; then
    check "$1"
    exit
fi

# Portable CI also checks the gate, without claiming to run the listed cases.
dir=$(realpath "$(mktemp -d)")
trap 'rm -rf -- "$dir"' EXIT
awk -v cli="$cli" -v dir="$dir" '
    BEGIN { split(cli, names, "\n"); for (i in names) cmd[names[i]] = 1 }
    function results() {
        for (i = 1; i <= count; i++) print lines[i] > file
        count = 0
    }
    {
        n = split($0, a, "/")
        if (n == 1) results()
        file = dir ((a[1] in cmd) ? "/cli" : "/control")
        print "=== RUN   " $0 > file
        lines[++count] = sprintf("%*s--- PASS: %s (0.01s)", 4*(n-1), "", $0)
    }
    END { results() }
' "$list"
pkg=github.com/glebvmx/rattle-acl-engine/control
printf 'PASS\nok  %s  0.01s\n' "$pkg" "$pkg/cmd/acl" >"$dir/summaries"
assemble() {
    cat "$dir/control"
    head -n 2 "$1"
    cat "$dir/cli"
    tail -n +3 "$1"
}
assemble "$dir/summaries" >"$dir/full"
check "$dir/full"
# Exercise the --go entry point in a private checkout. Keep the two
# package summaries even when the guest subtree vanishes from the log.
suite=$dir/suite
mkdir -p "$suite"/{scripts,control/cmd/acl,.work,bin}
cp scripts/{verify.sh,check-results.sh,check-results.awk,required-tests.txt} "$suite/scripts/"
sed -n '/^func Test/p' control/*_test.go >"$suite/control/examples_test.go"
sed -n '/^func Test/p' control/cmd/acl/*_test.go >"$suite/control/cmd/acl/examples_test.go"
cat >"$suite/bin/go" <<'STUB'
#!/bin/sh
case "$1" in
    vet) exit "$VET_RC" ;;
    test)
        if [ "${ACL_QEMU:-}" = "$EXPECTED_QEMU" ]; then cat "$LOG"; else cat "$WITHOUT_GUEST"; fi
        exit "$TEST_RC" ;;
    *) exit 99 ;;
esac
STUB
printf '#!/bin/sh\nexit 98\n' >"$suite/bin/qemu-system-x86_64"
chmod +x "$suite/bin/"*
grep -Fv 'TestRecoveryConsumer/power-cut' "$dir/full" >"$dir/without-guest"
go_suite() {
    PATH="$suite/bin:$PATH" ACL_QEMU="$1" LOG="$dir/$2" WITHOUT_GUEST="$dir/without-guest" \
        EXPECTED_QEMU="$suite/bin/qemu-system-x86_64" VET_RC="$3" TEST_RC="$4" \
        bash "$suite/scripts/verify.sh" --go >"$dir/observed" 2>&1
}
printf 'preserve\n' >"$suite/.work/control-go.log"
go_suite "$suite/bin/qemu-system-x86_64" full 0 0
cmp "$dir/full" "$dir/observed"
if go_suite "$suite/bin/qemu-system-x86_64" without-guest 0 0; then
    echo "Accepted --go without guest results" >&2
    exit 1
fi
grep -Fxq 'Missing PASS for TestRecoveryConsumer/power-cut' "$dir/observed"
go_suite '' full 0 0
cmp "$dir/full" "$dir/observed"
if go_suite relative full 0 0; then echo "Accepted relative QEMU path" >&2; exit 1; fi
grep -Fq 'Power-cut check requires' "$dir/observed"
if go_suite '' full 17 0; then echo "Ignored vet failure" >&2; exit 1; fi
if go_suite '' full 0 17; then echo "Ignored test failure" >&2; exit 1; fi
cmp "$dir/full" "$dir/observed"
grep -Fxq preserve "$suite/.work/control-go.log"
test ! -e "$suite/.work/full-e2e.sha256"
test ! -e "$suite/.work/e2e.sha256"
test -z "$(find "$suite/.work" -name 'go-check-*' -print -quit)"

# Reject additional host events even if every required result survives.
for name in TestTraffic/extra TestRecoveryConsumer/power-cut/extra TestRecheckLiveCLI/extra TestTraffic/live-exact#01; do
    for kind in start result pair; do
        awk -v name="$name" -v parent="${name%/*}" -v kind="$kind" '
            { print }
            $2 == "RUN" && $3 == parent && kind != "result" { print "=== RUN   " name }
            $2 == "PASS:" && $3 == parent && kind != "start" {
                printf "%*s--- PASS: %s (0.01s)\n", 4*(split(name, parts, "/")-1), "", name
            }
        ' "$dir/full" >"$dir/extra"
        if check "$dir/extra" >"$dir/error"; then echo "Accepted extra $kind $name" >&2; exit 1; fi
        grep -Fq "for $name" "$dir/error"
    done
done
for ending in '(' '(0.01s' '(0.01s)extra' '(bad)' '(0.0s)'; do
    sed "s/^--- PASS: TestTraffic .*/--- PASS: TestTraffic $ending/" "$dir/full" >"$dir/partial"
    if check "$dir/partial" >"$dir/error"; then echo "Accepted broken PASS $ending" >&2; exit 1; fi
    grep -Fxq 'Missing PASS for TestTraffic' "$dir/error"
done
for edit in '1,2d' '3,4d' '1d' '2d' '3d' '4d' '4s|/cmd/acl||' '4s/0.01s/(cached)/'; do
    sed "$edit" "$dir/summaries" >"$dir/broken"
    assemble "$dir/broken" >"$dir/truncated"
    if check "$dir/truncated" >"$dir/error"; then echo "Accepted broken package result $edit" >&2; exit 1; fi
done
# Additional diagnostics, including a nested guest's output, cannot
# replace a host result. Only correctly indented lines count.
{ printf '    --- PASS: TestTraffic (0.01s)\n'; cat "$dir/full"; } >"$dir/guest"
check "$dir/guest"
sed '/^--- PASS: TestTraffic /d' "$dir/guest" >"$dir/no-host"
if check "$dir/no-host" >"$dir/error"; then echo "Accepted guest for host" >&2; exit 1; fi
grep -Fxq 'Missing PASS for TestTraffic' "$dir/error"

for name in TestTraffic TestTraffic/live-exact TestRecheckLiveCLI TestRecheckLiveCLI/drift-PASS; do
    start="=== RUN   $name"
    grep -Fxv "$start" "$dir/full" >"$dir/no-run"
    awk -v start="$start" '{ print; if ($0 == start) print }' "$dir/full" >"$dir/two-runs"
    awk -v start="$start" -v line="--- PASS: $name (" '
        $0 != start { print; if (index($0, line)) print start }
    ' "$dir/full" >"$dir/late-run"
    { printf '    %s\n' "$start"; cat "$dir/no-run"; } >"$dir/nested-run"
    for fault in no-run two-runs late-run nested-run; do
        if check "$dir/$fault" >"$dir/error"; then echo "Accepted $fault for $name" >&2; exit 1; fi
        grep -Fq "RUN for $name" "$dir/error"
    done
    # Relocate a real result without changing the set of test names.
    line=$(grep -F -- "--- PASS: $name (" "$dir/full")
    grep -Fv -- "--- PASS: $name (" "$dir/full" >"$dir/rest"
    if [[ $name == TestTraffic* ]]; then
        { head -n -2 "$dir/rest"; echo "$line"; tail -n 2 "$dir/rest"; } >"$dir/moved"
    else
        { echo "$line"; cat "$dir/rest"; } >"$dir/moved"
    fi
    awk -v line="$line" '{ print; if ($0 == line) print }' "$dir/full" >"$dir/duplicate"
    { cat "$dir/rest"; echo "$line"; } >"$dir/appended"
    for fault in moved duplicate appended; do
        if check "$dir/$fault" >"$dir/error"; then echo "Accepted $fault result $name" >&2; exit 1; fi
        grep -Fxq "Misplaced or duplicate PASS for $name" "$dir/error"
    done
done
# Keep both records in the correct package but detach a child from its parent.
for name in TestTraffic/live-exact TestRecoveryConsumer/power-cut/after-sync TestRecheckLiveCLI/drift-PASS; do
    parent=${name%/*}
    awk -v child="=== RUN   $name" -v parent="=== RUN   $parent" '
        $0 == parent { print child }
        $0 != child
    ' "$dir/full" >"$dir/early"
    line=$(grep -F -- "--- PASS: $name (" "$dir/full")
    awk -v child="$line" -v parent="--- PASS: $parent (" '
        index($0, parent) { print child }
        $0 != child
    ' "$dir/full" >"$dir/reversed"
    for fault in early reversed; do
        if check "$dir/$fault" >"$dir/error"; then echo "Accepted $fault for $name" >&2; exit 1; fi
        grep -Fq "for $name" "$dir/error"
    done
done
# Move the last grandchild start past the top-level PASS, leaving both
# sequences in order and the immediate parent's result still pending.
child=TestChoiceBinding/translation/swap
awk -v start="=== RUN   $child" '
    $0 == start { late = $0; next }
    { print }
    /^--- PASS: TestChoiceBinding / { if (!late) exit 1; print late }
' "$dir/full" >"$dir/late-child"
if check "$dir/late-child" >"$dir/error"; then echo "Accepted start after family PASS" >&2; exit 1; fi
grep -Fxq "Out-of-order RUN for $child" "$dir/error"

# Keep both sequences identical but reopen a completed sibling subtree.
child=TestChoiceBinding/forwarding/swap
awk -v child="$child" -v sibling=TestChoiceBinding/translation '
    $3 == child { held[$2] = $0; next }
    { print }
    $3 == sibling && $2 in held { print held[$2]; n++ }
    END { if (n != 2) exit 1 }
' "$dir/full" >"$dir/reopened"
if check "$dir/reopened" >"$dir/error"; then echo "Accepted reopened sibling" >&2; exit 1; fi
grep -Fxq "Out-of-order RUN for $child" "$dir/error"

# Preserve parent order but exchange two sibling starts or results.
for pair in TestTraffic/live-exact,live-counters TestRecoveryConsumer/power-cut/after-sync,before-readback TestRecheckLiveCLI/drift-PASS,drift-FAIL; do
    a=${pair%,*}
    b=${a%/*}/${pair#*,}
    for marker in RUN PASS:; do
        awk -v a="$a" -v b="$b" -v marker="$marker" '
            $2 == marker && $3 == a { first = NR }
            $2 == marker && $3 == b { second = NR }
            { lines[NR] = $0 }
            END {
                if (!first || !second) exit 1
                for (i = 1; i <= NR; i++)
                    print lines[i == first ? second : (i == second ? first : i)]
            }
        ' "$dir/full" >"$dir/swapped"
        if check "$dir/swapped" >"$dir/error"; then echo "Accepted swapped $marker for $a" >&2; exit 1; fi
        grep -Fq "Out-of-order result for $a" "$dir/error"
    done
done
while IFS= read -r name; do
    grep -Fv -- "--- PASS: $name (" "$dir/full" >"$dir/short"
    if check "$dir/short" >"$dir/error"; then
        echo "Accepted missing $name" >&2
        exit 1
    fi
    grep -Fxq "Missing PASS for $name" "$dir/error"
done <"$list"
for status in SKIP FAIL; do
    { cat "$dir/full"; echo "--- $status: Other (0.01s)"; } >"$dir/status"
    if check "$dir/status"; then exit 1; fi
done
echo "Checked the --go entry point, every required omission, incomplete lines, package ownership, serial RUN and PASS order, extra events, duplicates, summaries, guest output, SKIP and FAIL"
