// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Synthetic input policies only. No platform state or writer is involved.
func TestGatewayBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	ctx := context.Background()
	put := func(s string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "snapshot.json")
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(f Files, violation string) Witness {
		t.Helper()
		_, err := Verify(ctx, "..", f)
		if violation == "" {
			if err != nil {
				t.Fatal(err)
			}
			return Witness{}
		}
		var reject *Rejection
		var report struct {
			Status     string
			Violations map[string]Witness
		}
		if !errors.As(err, &reject) || reject.Code != 1 || json.Unmarshal(reject.Report, &report) != nil || report.Status != "FAIL" {
			t.Fatal("expected policy failure", violation, err)
		}
		w, ok := report.Violations[violation]
		if !ok {
			t.Fatal("missing witness", violation)
		}
		return w
	}
	f := exampleFiles(t)
	wide := "../examples/candidate.json"
	check(f, "")
	check(Files{f.Current, wide, f.Operator}, "unauthorized")
	check(Files{wide, f.Candidate, put(emptyGuard)}, "")
	eq, err := CheckEquivalent(ctx, "..", f.Candidate, "../examples/split.json", DefaultBudget)
	if err != nil || eq.Status != "EQUIVALENT" {
		t.Fatal("split", eq.Status, err)
	}

	const ssh = `{"action":"permit","protocol":"tcp","src":"192.0.2.99/32","dst":"198.51.100.8/32","sport":[0,65535],"dport":[22,22]}`
	policy := removalInput(t, ssh)
	required := put(`{"exceptions":[],"management":[` + ssh + `],"forbidden":[]}`)
	check(Files{policy, policy, required}, "")
	check(Files{policy, f.Current, required}, "missing_management")
	blocked := put(`{"exceptions":[` + ssh + `],"management":[],"forbidden":[` + ssh + `]}`)
	check(Files{f.Current, policy, blocked}, "isolation_violation")
	check(Files{policy, policy, blocked}, "isolation_violation")

	allow := strings.Replace(ssh, "192.0.2.99/32", "192.0.2.0/24", 1)
	deny := strings.Replace(ssh, "permit", "deny", 1)
	guard := put(`{"exceptions":[` + allow + `],"management":[],"forbidden":[` + ssh + `]}`)
	check(Files{f.Current, removalInput(t, deny, allow), guard}, "")
	w := check(Files{f.Current, removalInput(t, allow, deny), guard}, "isolation_violation")
	if w.Src != "192.0.2.99" || w.Dst != "198.51.100.8" || w.Dport != 22 || w.Protocol != "tcp" ||
		w.Previous.Index != nil || w.Previous.Action != "deny" || w.Candidate.Index == nil || *w.Candidate.Index != 0 || w.Candidate.Action != "permit" {
		t.Fatal("wrong first match", w)
	}

	data, err := os.ReadFile("../examples/backend-running.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range [][2]string{
		{`"family": "ip"`, `"family": "inet"`},
		{"rattle_acl", "foreign_gateway"},
		{`"policy": "drop"`, `"policy": "accept"`},
		{`"hook": "input"`, `"hook": "forward"`},
		{`"prio": 0`, `"prio": 10`},
	} {
		changed := strings.ReplaceAll(string(data), edit[0], edit[1])
		if changed == string(data) || !json.Valid([]byte(changed)) {
			t.Fatal("invalid fixture", edit)
		}
		requireUnknownLive(t, LiveFiles{f, put(changed), 7})
	}
}
