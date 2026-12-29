// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type record = map[string]any

func command(t *testing.T, code int, args ...string) record {
	t.Helper()
	var out bytes.Buffer
	argv := append([]string{args[0], "-root", "../../.."}, args[1:]...)
	got := run(context.Background(), argv, &out)
	var result record
	if got != code || json.Unmarshal(out.Bytes(), &result) != nil ||
		(code == 2 && result["status"] != "UNKNOWN") || result["transaction"] != nil || result["ruleset"] != nil {
		t.Fatalf("args %v exit %d, %s", argv, got, out.Bytes())
	}
	return result
}
func tempJSON(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestReplayCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	base := "../../../examples/"
	input := []string{base + "current.json", base + "profile-rejected.json", base + "profile-operator.json"}
	first := command(t, 1, append([]string{"profile"}, input...)...)
	if first["status"] != "FAIL" || len(first["input_sha256"].(record)) != 3 {
		t.Fatal(first)
	}
	replay := func(code int, files []string, raw []byte) record {
		args := append([]string{"replay"}, files...)
		return command(t, code, append(args, tempJSON(t, raw))...)
	}
	second := replay(1, input, encode(t, first))
	raw := encode(t, second)
	checkSpecIdentity(t, append([]string{"replay"}, input...), raw)
	third := replay(1, input, raw)
	// Both source ports are genuine violations on this wider fixture.
	// A replay must still identify the first witness in the prior report.
	wide := append([]string(nil), input...)
	for i := 1; i <= 2; i++ {
		data, err := os.ReadFile(input[i])
		if err != nil {
			t.Fatal(err)
		}
		wider := bytes.ReplaceAll(data, []byte("[43000,43000]"), []byte("[43000,43001]"))
		if bytes.Equal(data, wider) {
			t.Fatal("missing port fixture")
		}
		wide[i] = tempJSON(t, wider)
	}
	expanded := command(t, 1, append([]string{"profile"}, wide...)...)
	next := replay(1, wide, encode(t, expanded))
	witness := next["violations"].(record)["isolation_violation"].(record)
	if witness["sport"] != float64(43000) {
		t.Fatal(witness)
	}
	witness["sport"] = 43001
	t.Run("different_valid_packet", func(t *testing.T) {
		command(t, 2, "replay", wide[0], wide[1], wide[2], tempJSON(t, encode(t, next)))
	})
	for _, field := range []string{"spec_sha256", "coverage_sha256", "interfaces_sha256", "network_sha256", "profile_sha256"} {
		t.Run("missing_"+field, func(t *testing.T) {
			var incomplete record
			if err := json.Unmarshal(raw, &incomplete); err != nil {
				t.Fatal(err)
			}
			if _, ok := incomplete[field]; !ok {
				t.Fatal("missing original digest")
			}
			delete(incomplete, field)
			command(t, 2, "replay", input[0], input[1], input[2], tempJSON(t, encode(t, incomplete)))
		})
	}
	if !reflect.DeepEqual(first, second) || !reflect.DeepEqual(second, third) {
		t.Fatal(first, second, third)
	}
	// Keep the inputs and witness intact. Only the Coverage.antt digest
	// comes from v0.0.3, where the same profile produced a valid FAIL.
	first["coverage_sha256"] = "da21bda1603933ce5c1dcf3e1bd551079c66a29198b0fa0d42fe8da3b39162f8"
	old := tempJSON(t, encode(t, first))
	// Both commands must identify the stale dependency before invoking AnTT.
	const staleCoverage = "proof model changed: Coverage"
	if got := command(t, 2, "replay", input[0], input[1], input[2], old); got["reason"] != staleCoverage {
		t.Fatal(got)
	}
	if got := command(t, 2, "recheck", "profile", input[0], input[1], input[2], old); got["reason"] != staleCoverage {
		t.Fatal(got)
	}
	for i, path := range input {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stale := append([]string{}, input...)
		stale[i] = tempJSON(t, append(b, ' '))
		replay(2, stale, raw)
	}
	for _, bad := range [][]byte{nil, []byte("null"), raw[:len(raw)-1], append([]byte("{\"schema\":0,"), raw[1:]...)} {
		replay(2, input, bad)
	}
	for _, change := range []func(record, record){
		func(r, w record) { r["status"] = "PASS" },
		func(r, w record) { r["status"] = "UNKNOWN" },
		func(r, w record) { r["extra"] = true },
		func(r, w record) { r["certificate"] = true },
		func(r, w record) { r["profile_sha256"] = "changed" },
		func(r, w record) { r["input_sha256"].(record)["report"] = "extra" },
		func(r, w record) { r["input_sha256"].(record)["operator"] = "bad" },
		func(r, w record) { delete(r["input_sha256"].(record), "candidate") },
		func(r, w record) { r["violations"] = record{} },
		func(r, w record) { r["violations"].(record)["unauthorized"] = w },
		func(r, w record) { w["sport"] = 43001 },
		func(r, w record) { w["iif"] = "name:lan0" },
		func(r, w record) { w["candidate"].(record)["action"] = "deny" },
		func(r, w record) { w["candidate"].(record)["index"] = 0 },
		func(r, w record) { w["previous"].(record)["index"] = 1 },
	} {
		var r record
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		w := r["violations"].(record)["isolation_violation"].(record)
		change(r, w)
		replay(2, input, encode(t, r))
	}
}
func TestRemovalCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local Rattle checker")
	}
	permit, err := os.ReadFile("../../../examples/approved.json")
	if err != nil {
		t.Fatal(err)
	}
	var list []record
	if err := json.Unmarshal(permit, &list); err != nil || len(list) != 1 {
		t.Fatal(err)
	}
	deny := record{}
	for k, v := range list[0] {
		deny[k] = v
	}
	deny["action"] = "deny"
	path := tempJSON(t, encode(t, []record{deny, deny, list[0]}))
	good := command(t, 0, "remove", path, "0")
	bad := command(t, 1, "remove", path, "1", "0")
	if good["status"] != "EQUIVALENT" || string(encode(t, good["old_to_new"])) != "[null,0,1]" || bad["status"] != "DIFFERENT" {
		t.Fatal(good, bad)
	}
	for _, args := range [][]string{{path}, {path, "0", "0"}, {path, "-1"}, {path, "3"}, {path, "x"}, {"-budget", "1", path, "0"}} {
		command(t, 2, append([]string{"remove"}, args...)...)
	}
}
