// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
)

func TestDiagnosticCLI(t *testing.T) {
	dir := "../../../examples/"
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"diff", dir + "current.json", dir + "candidate.json", dir + "operator.json"}, 1},
		{[]string{"diff", dir + "current.json", dir + "approved.json", dir + "operator.json"}, 0},
		{[]string{"diff", "-budget", "40", dir + "current.json", dir + "candidate.json", dir + "operator.json"}, 2},
		{[]string{"verify", "-budget", "1", dir + "current.json", dir + "approved.json", dir + "operator.json"}, 2},
		{[]string{"verify", dir + "current.json", dir + "candidate.json"}, 2},
		{[]string{"equivalent", "-budget", "1", dir + "current.json", dir + "candidate.json"}, 2},
		{[]string{"shadow", dir + "shadow.json", "-1"}, 2},
		{[]string{"shadow", dir + "shadow.json", "wrong"}, 2},
		{[]string{"backend", "-generation", "-1"}, 2},
		{[]string{"backend", "-budget", "1", dir + "current.json", dir + "approved.json", dir + "operator.json", dir + "backend-running.json"}, 2},
		{[]string{"equivalent", dir + "current.json", dir + "approved.json", dir + "operator.json"}, 2},
		{[]string{"profile", dir + "current.json"}, 2},
		{[]string{"replay", dir + "current.json", dir + "approved.json", dir + "operator.json"}, 2},
		{nil, 2},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		code := run(context.Background(), tc.args, &out)
		var result map[string]any
		if code != tc.code || json.Unmarshal(out.Bytes(), &result) != nil || result["ruleset"] != nil {
			t.Fatal(tc.args, code, out.String())
		}
		if code == 2 {
			if len(result) != 2 || result["status"] != "UNKNOWN" || result["reason"] == "" {
				t.Fatal(result)
			}
		} else if result["kind"] != "diagnostic" || result["status"] != nil {
			t.Fatal(result)
		}
	}
}

func TestEngineCLI(t *testing.T) {
	ctx := context.Background()
	for _, flag := range []string{"version", "--version"} {
		var out bytes.Buffer
		var meta map[string]string
		if run(ctx, []string{flag}, &out) != 0 || json.Unmarshal(out.Bytes(), &meta) != nil ||
			meta["name"] != "Rattle ACL Engine" || meta["version"] != "0.0.11" ||
			meta["kind"] != "version" || len(meta) != 5 {
			t.Fatal(flag, out.String())
		}
		manifest, err := os.ReadFile("../../../MODULE.bazel")
		if err != nil || meta["core"] != "rattle_net_acl" || meta["core_version"] != "0.0.2" ||
			!bytes.Contains(manifest, []byte(`module(name = "`+meta["core"]+`", version = "`+meta["core_version"]+`")`)) {
			t.Fatal("core version mismatch", meta, err)
		}
	}
	for _, flag := range []string{"help", "-h", "--help"} {
		var out bytes.Buffer
		if run(ctx, []string{flag}, &out) != 0 || !bytes.Contains(out.Bytes(), []byte("Rattle ACL Engine")) || !bytes.Contains(out.Bytes(), []byte("verify")) {
			t.Fatal(flag, out.String())
		}
	}
	for _, args := range [][]string{{"version", "file"}, {"help", "verify"}, {"verify", "--help"}, {"diff", "--version"}} {
		var out bytes.Buffer
		var report map[string]any
		if run(ctx, args, &out) != 2 || json.Unmarshal(out.Bytes(), &report) != nil || report["status"] != "UNKNOWN" {
			t.Fatal(args, out.String())
		}
	}
}
