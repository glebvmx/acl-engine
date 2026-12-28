// SPDX-License-Identifier: Apache-2.0

package control

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestReleaseArchives(t *testing.T) {
	for _, r := range []struct{ version, revision, sha string }{
		{"0.0.1", "bffc0ee6dc6ca6620b93f4eabcf16099140f09e2", "fd720a3327b4cd134d330cf920749de150dc5b455adc70d8fdc2ff1ae7ec2431"},
		{"0.0.2", "3e5ce44cfa3b76551d0a9ccc4a892a7411c74c9d", "8738a584b22b9077d59ccbe0b8c04f67481fe67a147facd7d8fc88274c47f805"},
	} {
		name := "rattle_net_acl-" + r.version
		raw, err := os.ReadFile("../dist/" + name + ".tar.gz")
		if err != nil || digest(raw) != r.sha {
			t.Fatal(name, "archive checksum", err)
		}
		git := func(args ...string) []byte {
			cmd := exec.Command("git", args...)
			cmd.Dir = ".."
			out, e := cmd.Output()
			if e != nil {
				t.Fatal(e)
			}
			return out
		}
		files := []string{"BUILD.bazel", "LICENSE", "MODULE.bazel", "proofs/Indexed.antt", "proofs/Invariants.antt", "proofs/Lib.antt", "specs/Lib.antt", "src/lib.rt"}
		// Installed archives also work in checkouts without the original history.
		if cmd := exec.Command("git", "cat-file", "-e", r.revision+"^{commit}"); cmd.Run() != nil {
			if os.Getenv("ACL_REQUIRE_HISTORY") == "1" {
				t.Fatal("missing source commit", r.revision)
			}
			t.Log("pinned bytes checked, original Git tree unavailable", name)
			continue
		}
		if !slices.Equal(files, strings.Fields(string(git("ls-tree", "-r", "--name-only", r.revision, "--", "BUILD.bazel", "LICENSE", "MODULE.bazel", "proofs", "specs", "src")))) {
			t.Fatal("incorrect package input set")
		}
		expected := map[string][]byte{}
		for _, file := range files {
			expected[name+"/"+file] = git("show", r.revision+":"+file)
		}
		dirs := map[string]bool{name: true, name + "/proofs": true, name + "/specs": true, name + "/src": true}
		zipped, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(zipped)
		seen := false
		for {
			h, e := tr.Next()
			if e == io.EOF {
				break
			}
			if e != nil {
				t.Fatal(e)
			}
			if h.Typeflag == tar.TypeXGlobalHeader {
				if seen || h.PAXRecords["comment"] != r.revision {
					t.Fatal("incorrect package revision")
				}
				seen = true
				continue
			}
			key := strings.TrimSuffix(h.Name, "/")
			if h.Typeflag == tar.TypeDir && dirs[key] {
				delete(dirs, key)
				continue
			}
			data, ok := expected[h.Name]
			if !ok || h.Typeflag != tar.TypeReg || h.Size != int64(len(data)) {
				t.Fatal("unexpected entry", h.Name)
			}
			file, e := io.ReadAll(tr)
			if e != nil || !bytes.Equal(data, file) {
				t.Fatal("incorrect entry", h.Name)
			}
			delete(expected, h.Name)
		}
		if err := zipped.Close(); err != nil || !seen || len(dirs)+len(expected) > 0 {
			t.Fatal("incomplete package", name)
		}
		t.Log(fmt.Sprintf("Verified all 8 package files against %s", r.revision))
	}
}
