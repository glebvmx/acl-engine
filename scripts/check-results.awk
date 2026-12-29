# SPDX-License-Identifier: Apache-2.0
# The first file lists required names, one per line. Match Go's indentation
# so diagnostics and the nested kernel process cannot stand in for a parent.
BEGIN {
    pkg[1] = "github.com/glebvmx/rattle-acl-engine/control"
    pkg[2] = pkg[1] "/cmd/acl"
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
/^ *--- PASS: Test[A-Za-z0-9_]+(\/[A-Za-z0-9_-]+)* \([0-9]+[.][0-9][0-9]s\)$/ {
    depth = split($3, parts, "/") - 1
    if (index($0, "--- PASS: " $3 " (") == 1 + 4 * depth)
        seen[$3] = 1
}
END {
    for (name in required)
        if (!(name in seen)) {
            print "Missing PASS for " name
            failed = 1
        }
    if (failed || passes != 2 || packages != 2 || !("TestLocalVerifier" in required)) exit 1
}
