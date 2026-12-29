#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
list=scripts/required-tests.txt
check() { awk -f scripts/check-results.awk "$list" "$1"; }
# Refuse a top-level omission even if both the log and the list lose it.
sort -cu "$list"
diff -u <(sed -n 's/^func \(Test[A-Za-z0-9_]*\)(.*/\1/p' control/{,cmd/acl/}*_test.go | sort) <(grep -v / "$list")
if [[ $# != 1 ]]; then echo "Expected one full test log or --self-test" >&2; exit 2; fi
if [[ $1 != --self-test ]]; then
    check "$1"
    exit
fi

# Portable CI also checks the gate, without claiming to run the listed cases.
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
awk '{n = split($0, a, "/"); printf "%*s--- PASS: %s (0.01s)\n", 4*(n-1), "", $0}' "$list" >"$dir/full"
pkg=github.com/glebvmx/rattle-acl-engine/control
printf 'PASS\nok  %s  0.01s\n' "$pkg" "$pkg/cmd/acl" >>"$dir/full"
check "$dir/full"
for ending in '(' '(0.01s' '(0.01s)extra' '(bad)' '(0.0s)'; do
    sed "s/^--- PASS: TestTraffic .*/--- PASS: TestTraffic $ending/" "$dir/full" >"$dir/partial"
    if check "$dir/partial" >"$dir/error"; then echo "Accepted broken PASS $ending" >&2; exit 1; fi
    grep -Fxq 'Missing PASS for TestTraffic' "$dir/error"
done
for edit in '1,2d' '3,4d' '1d' '2d' '3d' '4d' '4s|/cmd/acl||' '4s/0.01s/(cached)/'; do
    { head -n -4 "$dir/full"; tail -n 4 "$dir/full" | sed "$edit"; } >"$dir/truncated"
    if check "$dir/truncated"; then echo "Accepted broken package result $edit" >&2; exit 1; fi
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
echo "Checked every required omission, incomplete lines, package summaries, SKIP and FAIL"
