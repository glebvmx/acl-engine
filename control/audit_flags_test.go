// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"strings"
	"testing"
)

func checkAuditFlags(t *testing.T, p proposal) {
	t.Helper()
	hits := p.report["violations"].(object)
	for _, reason := range []string{"unauthorized", "missing_management", "isolation_violation"} {
		assignment := format("%s = %t;", reason, hits[reason] != nil)
		if strings.Count(p.claim, assignment) != 1 || strings.Count(p.binding, assignment) != 1 {
			t.Fatal("missing audit field", assignment)
		}
	}
}

func TestAuditFlags(t *testing.T) {
	// Suppress the exception for the forbidden WAN packet.
	d := docsFor(t, "profile", "current", "profile-rejected", "profile-operator")
	op := document(d["operator"]).(object)
	op["exceptions"] = array(op["exceptions"])[:2]
	d["operator"] = encodeTest(t, op)
	p := modelCase(t, "profile", d, "FAIL")
	checkAuditFlags(t, p)
	hits := p.report["violations"].(object)
	w := hits["unauthorized"].(object)
	if len(hits) != 2 || !sameJSON(w, hits["isolation_violation"]) || w["family"] != 6 ||
		w["src"] != "::1" || w["dst"] != "::1" || w["protocol"] != "udp" ||
		w["sport"] != uint64(43000) || w["dport"] != uint64(42000) {
		t.Fatal("expected coincident reasons", hits)
	}
	prev, next := w["previous"].(Decision), w["candidate"].(Decision)
	if prev.Index != nil || prev.Action != "deny" || next.Action != "permit" || next.Index == nil || *next.Index != 1 {
		t.Fatal("wrong decision pair", prev, next)
	}
	rejectProof(t, p, strings.Replace(p.claim, "isolation_violation = true;", "isolation_violation = false;", 1), p.binding, "witness_audit")
	rejectProof(t, p, p.claim, strings.Replace(p.binding, "missing_management = false;", "missing_management = true;", 1), "submitted_audit")
	rejectProof(t, p, p.claim, strings.Replace(p.binding, "candidate = "+decisionProof(next), "candidate = "+decisionProof(prev), 1), "submitted_audit")
	p.report["input_sha256"] = d.hashes()
	d["report"] = encodeTest(t, p.report)
	if _, err := generate(context.Background(), "replay", d, DefaultBudget); err != nil {
		t.Fatal(err)
	}
	delete(hits, "isolation_violation")
	d["report"] = encodeTest(t, p.report)
	rejectModel(t, "replay", d, DefaultBudget)
}
