// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecheckDrift(t *testing.T) {
	for _, mode := range []string{"measure", "verify", "profile", "execution", "tracking", "translation", "routing", "forwarding"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			keys := strings.Fields("current candidate operator")
			switch mode {
			case "execution":
				keys = []string{"snapshot", "query"}
			case "forwarding":
				keys = append(keys, "bindings", "routes", "pin")
			case "routing":
				keys = append(keys, "routes", "query")
			case "translation":
				keys = append(keys, "bindings")
			}
			write := func(path, value string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			paths := make([]string, len(keys))
			pins := object{}
			for i, key := range keys {
				paths[i] = filepath.Join(dir, key)
				write(paths[i], key)
				pins[key] = digest([]byte(key))
			}
			report := filepath.Join(dir, "report")
			write(report, "{}")
			check := func() error {
				return confirmRecheck(context.Background(), mode, paths, pins, report, []byte("{}"))
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
			for i, key := range keys {
				write(paths[i], key+" ")
				if err := check(); err == nil {
					t.Fatal("missed changed input", key)
				}
				write(paths[i], key)
			}
			write(report, "{} ")
			if err := check(); err == nil {
				t.Fatal("missed changed report")
			}
			if err := os.Remove(report); err != nil {
				t.Fatal(err)
			}
			if err := check(); err == nil {
				t.Fatal("missed removed report")
			}
		})
	}
}
