// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"testing"
)

func TestProfileMeasureCLI(t *testing.T) {
	const root = "../../../examples/"
	const mode = "profile-measure"
	inputs := []string{root + "profile-approved.json", root + "profile-rejected.json", root + "profile-operator.json"}
	if r := command(t, 2, append([]string{mode, "--budget", "4265"}, inputs...)...); len(r) != 2 || r["reason"] != "budget exhausted" {
		t.Fatal(r)
	}
	if r := command(t, 2, mode, inputs[0], tempJSON(t, []byte("[{}]")), inputs[2]); len(r) != 2 {
		t.Fatal(r)
	}
	if testing.Short() {
		return
	}
	if command(t, 1, append([]string{"profile"}, inputs...)...)["status"] != "FAIL" {
		t.Fatal("profile accepted an isolation violation")
	}
	report := command(t, 0, append([]string{mode, "--budget", "4266"}, inputs...)...)
	if report["status"] != nil || report["schema"] != "dual-stack-volumes/v1" || len(report["rows"].([]any)) != 30 || report["work"] != float64(4266) {
		t.Fatal("unexpected profile measurement")
	}
	wan := report["rows"].([]any)[23].(record)
	if wan["ingress"] != "name:wan0" || wan["egress"] != "absent" || wan["family"] != float64(6) || wan["counts"].(record)["added"] != "1" || wan["counts"].(record)["isolation_violation"] != "1" {
		t.Fatal(wan)
	}
	saved := encode(t, report)
	checkSpecIdentity(t, append([]string{mode}, inputs...), saved)
	repeat := func(want int, paths []string, data []byte) {
		t.Helper()
		args := append([]string{"recheck", mode}, paths...)
		got := command(t, want, append(args, tempJSON(t, data))...)
		if want == 0 && (len(got) != 3 || got["status"] != "MATCH") || want == 2 && len(got) != 2 {
			t.Fatal(got)
		}
	}
	repeat(0, inputs, saved)
	for i, path := range inputs {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := append([]string(nil), inputs...)
		changed[i] = tempJSON(t, append(b, ' '))
		repeat(2, changed, saved)
	}
	for _, edit := range []func(record, []any){
		func(r record, a []any) { r["rows"] = a[1:] },
		func(r record, a []any) { a[0] = a[1] },
		func(r record, a []any) { a[0], a[2] = a[2], a[0] },
		func(r record, a []any) { a[0].(record)["ingress"] = "other" },
		func(r record, a []any) { a[0].(record)["family"] = 6 },
		func(r record, a []any) { a[0].(record)["extra"] = false },
		func(r record, a []any) { a[23].(record)["counts"].(record)["added"] = "01" },
		func(r record, a []any) { a[23].(record)["impact"].(record)["violating"] = "0" },
		func(r record, a []any) { r["binding"] = "/unexpected" },
		func(r record, a []any) { r["certificate"] = ".work/changed.antt" },
		func(r record, a []any) { r["status"] = "PASS" },
	} {
		var r record
		if err := json.Unmarshal(saved, &r); err != nil {
			t.Fatal(err)
		}
		edit(r, r["rows"].([]any))
		repeat(2, inputs, encode(t, r))
	}
}
