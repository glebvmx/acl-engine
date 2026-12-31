# SPDX-License-Identifier: Apache-2.0
# The first file lists required names, one per line. Match Go's indentation
# so diagnostics and the nested kernel process cannot stand in for a parent.
BEGIN {
    pkg[1] = "github.com/glebvmx/rattle-acl-engine/control"
    pkg[2] = pkg[1] "/cmd/acl"
    if (!length(cli)) failed = 1
    split(cli, names, "\n")
    for (i in names) cmd[names[i]] = 1
}
NR == FNR {
    if ($0 !~ /^Test[A-Za-z0-9_]+(\/[A-Za-z0-9_-]+)*$/ || $0 in required) {
        print "Invalid required test: " $0
        failed = 1
    }
    required[$0] = 1
    next
}
/--- (SKIP|FAIL):/ || /^FAIL/ { failed = 1 }
/^PASS$/ { last = NR; passes++ }
/^ok[[:space:]]/ {
    if (last != NR-1 || NF != 3 || $2 != pkg[++packages] || $3 !~ /^[0-9]+[.][0-9]+s$/)
        failed = 1
}
/^=== RUN/ {
    if (!($3 in required) || $0 != "=== RUN   " $3) {
        print "Unexpected or malformed RUN for " $3; failed = 1
        next
    }
    level = split($3, parts, "/")
    owner = (parts[1] in cmd) ? 2 : 1
    if (owner != packages + 1 || $3 in started || $3 in seen) {
        print "Misplaced or duplicate RUN for " $3
        failed = 1
    }
    # Serial Go -v emits all starts in a test family before its results.
    parent = $3
    if (!sub(/\/[^/]+$/, "", parent)) current = $3
    else if (current in seen || level > previous + 1 || active[level-1] != parent) {
        print "Out-of-order RUN for " $3
        failed = 1
    }
    # Serial subtests cannot return to a sibling that already finished.
    active[level] = $3
    previous = level
    started[$3] = ++runs
}
/^ *--- PASS:/ {
    depth = split($3, parts, "/") - 1
    if (index($0, "--- PASS:") != 1 + 4 * depth) next
    if (!($3 in required) || $0 !~ /^ *--- PASS: Test[A-Za-z0-9_]+(\/[A-Za-z0-9_-]+)* \([0-9]+[.][0-9][0-9]s\)$/) {
        print "Unexpected or malformed PASS for " $3; failed = 1
        next
    }
    # Each subtest belongs to the package declaring its top-level test.
    # The next package starts only after the previous PASS and ok lines.
    owner = (parts[1] in cmd) ? 2 : 1
    if (packages >= 2 || (owner != packages + 1 || $3 in seen)) {
        print "Misplaced or duplicate PASS for " $3
        failed = 1
    }
    # The parent result precedes the indented results for its children.
    parent = $3
    if (current != parts[1] || (sub(/\/[^/]+$/, "", parent) && !(parent in seen))) {
        print "Misplaced or duplicate PASS for " $3
        failed = 1
    }
    # The required results follow the observed serial RUN order, including
    # sibling subtests. The manifest itself has no execution order.
    if ($3 in started && started[$3] != ++results) {
        print "Out-of-order result for " $3
        failed = 1
    }
    seen[$3] = 1
}
END {
    for (name in required) {
        split(name, parts, "/")
        if (!(parts[1] in required)) failed = 1
        if (!(name in started)) {
            print "Missing RUN for " name
            failed = 1
        }
        if (!(name in seen)) {
            print "Missing PASS for " name
            failed = 1
        }
    }
    if (failed || passes != 2 || packages != 2 || !("TestLocalVerifier" in required)) exit 1
}
