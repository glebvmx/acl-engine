// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestBackendRejectionCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	base := "../../../examples/"
	files := []string{base + "current.json", base + "candidate.json", base + "operator.json", base + "backend-running.json"}
	args := []string{"backend", "-generation", "7"}
	report := command(t, 1, append(args, files...)...)
	if report["schema"] != "rattle-nft-rejection/v1" || report["status"] != "FAIL" ||
		report["comparison"] != "exact/v1" || report["snapshot"].(record)["generation"] != float64(7) ||
		report["violations"].(record)["unauthorized"] == nil || report["transaction_sha256"] != nil {
		t.Fatal(report)
	}
	limited := command(t, 2, append(append(args, "-budget", "1"), files...)...)
	if len(limited) != 2 || limited["reason"] == nil {
		t.Fatal("expected only UNKNOWN and a reason", limited)
	}
}
