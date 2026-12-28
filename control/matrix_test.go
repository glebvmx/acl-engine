// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BenchmarkProofMatrix includes the local checker. Use -benchtime=1x for a
// serial pass over all sizes and both the approved and rejected policies.
func BenchmarkProofMatrix(b *testing.B) {
	for _, size := range []int{128, 256, 512, MaxRules} {
		for _, overlap := range []bool{false, true} {
			docs := edgeSet(size, overlap)
			for _, kind := range []string{"approved", "rejected"} {
				b.Run(format("%d/overlap=%t/%s", size, overlap, kind), func(b *testing.B) {
					dir := b.TempDir()
					write := func(name string) string {
						raw, e := json.Marshal(docs[name])
						if e != nil {
							b.Fatal(e)
						}
						path := filepath.Join(dir, name)
						if e = os.WriteFile(path, raw, 0600); e != nil {
							b.Fatal(e)
						}
						return path
					}
					ctx := context.Background()
					files := Files{write("current"), write(kind), write("operator")}
					s, e := fingerprint(ctx, files)
					if e != nil {
						b.Fatal(e)
					}
					var cert, link string
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						a, e := VerifyWithBudget(ctx, "..", files, 5_000_000)
						if kind == "approved" {
							if e != nil || a.result.Input != s.hashes || a.result.Status != "PASS" {
								b.Fatal(e)
							}
							cert, link = a.result.Certificate, a.result.Binding
						} else {
							var r *Rejection
							var body struct {
								Status, Binding, Certificate string
								Input                        inputs `json:"input_sha256"`
								Violations                   map[string]Witness
							}
							if !errors.As(e, &r) || r.Code != 1 || json.Unmarshal(r.Report, &body) != nil || body.Status != "FAIL" || body.Input != s.hashes {
								b.Fatal(e)
							}
							w := body.Violations["isolation_violation"]
							if w.Candidate.Index == nil || *w.Candidate.Index != 46 || w.Dport != 22 {
								b.Fatal(w)
							}
							id := func(path string) string { return strings.TrimSuffix(filepath.Base(path), ".antt") }
							cert, link = id(body.Certificate), id(body.Binding)
						}
					}
					b.StopTimer()
					read := func(key string) []byte {
						data, e := os.ReadFile("../.work/" + key + ".antt")
						if e != nil || digest(data) != key {
							b.Fatal("proof evidence", e)
						}
						return data
					}
					claim := read(cert)
					leaves := 0
					if kind == "approved" {
						leaves = bytes.Count(claim, []byte("(cut ")) + 3
					}
					b.ReportMetric(float64(leaves), "leaves")
					b.ReportMetric(float64(len(claim)), "certificate-B")
					b.ReportMetric(float64(len(read(link))), "binding-B")
				})
			}
		}
	}
}
