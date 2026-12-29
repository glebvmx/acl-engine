// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestCounterMask(t *testing.T) {
	data, err := os.ReadFile("../examples/backend-running.json")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func(b []byte) *counterSnapshot {
		t.Helper()
		rules, err := decodeTable(b, true)
		if err != nil {
			t.Fatal(err)
		}
		m, err := maskCounters(b, len(rules))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	start := snapshot(data)
	max := bytes.ReplaceAll(data, []byte(`"packets": 0`), []byte(`"packets": 18446744073709551615`))
	max = bytes.ReplaceAll(max, []byte(`"bytes": 0`), []byte(`"bytes": 18446744073709551615`))
	end := snapshot(max)
	if !start.accepts(start) || !start.accepts(end) || end.accepts(start) || start.raw == end.raw {
		t.Fatal("unsigned boundary or wrap")
	}
	// A different spelling of a key changes the structure. The escaped
	// spelling itself still works if present in both original inputs.
	escaped := bytes.ReplaceAll(data, []byte("packets"), []byte(`pack\u0065ts`))
	updated := bytes.ReplaceAll(max, []byte("packets"), []byte(`pack\u0065ts`))
	if start.accepts(snapshot(updated)) || !snapshot(escaped).accepts(snapshot(updated)) {
		t.Fatal("escaped keys")
	}
	for _, bad := range []string{
		`"bytes": 0`, `"packets": 0, "pack\u0065ts": 0, "bytes": 0`,
		`"packets": -1, "bytes": 0`, `"packets": 0, "bytes": -0`,
		`"packets": 1.0, "bytes": 0`, `"packets": 0, "bytes": 1e3`,
		`"packets": 18446744073709551616, "bytes": 0`, `"packets": null, "bytes": 0`,
		`"packets": 0, "bytes": 0, "name": "counter"`,
	} {
		invalid := regexp.MustCompile(`"packets": 0,\s*"bytes": 0`).ReplaceAllLiteral(data, []byte(bad))
		if _, err := decodeTable(invalid, true); err == nil {
			t.Fatalf("invalid totals accepted: %s", bad)
		}
	}
}

// Change exactly one field of the genuine post-traffic listing, retaining its
// formatting. A canonical re-encoding would already fail the byte comparison.
func driftListing(t *testing.T, data []byte, kind string) []byte {
	t.Helper()
	edit := func(pattern string, index int, replacement string) []byte {
		hits := regexp.MustCompile(pattern).FindAllSubmatchIndex(data, -1)
		if index >= len(hits) {
			t.Fatal("fixture has no field", kind)
		}
		begin, end := hits[index][2], hits[index][3]
		if string(data[begin:end]) == replacement {
			t.Fatal("no mutation", kind)
		}
		return bytes.Join([][]byte{data[:begin], []byte(replacement), data[end:]}, nil)
	}
	const packet = `"packets"\s*:\s*([0-9]+)`
	switch kind {
	case "missing":
		return edit(`("packets")\s*:`, 1, `"lost"`)
	case "duplicate":
		return edit(packet, 1, `3, "packets": 4`)
	case "negative":
		return edit(packet, 1, "-1")
	case "fractional":
		return edit(packet, 1, "3.5")
	case "overflow":
		return edit(packet, 1, "18446744073709551616")
	case "packets reset":
		return edit(packet, 1, "0")
	case "bytes decrease":
		return edit(`"bytes"\s*:\s*([0-9]+)`, 1, "1")
	case "handle":
		return edit(`"handle"\s*:\s*([0-9]+)`, 3, "99999")
	case "order":
		var rows struct{ NFTables []json.RawMessage }
		if json.Unmarshal(data, &rows) != nil || len(rows.NFTables) != 7 {
			t.Fatal("expected two rules")
		}
		a, b := rows.NFTables[4], rows.NFTables[5]
		i, j := bytes.Index(data, a), bytes.Index(data, b)
		if i < 0 || j < i+len(a) {
			t.Fatal("duplicate rule positions")
		}
		return bytes.Join([][]byte{data[:i], b, data[i+len(a) : j], a, data[j+len(b):]}, nil)
	case "predicate":
		return edit(`"right"\s*:\s*(44000)`, 0, "44001")
	case "verdict":
		return edit(`("drop")\s*:\s*null`, 1, `"accept"`)
	case "table":
		return edit(`"name"\s*:\s*("rattle_acl")`, 0, `"another"`)
	case "metadata":
		return edit(`"version"\s*:\s*("[^"]+")`, 0, `"new"`)
	case "format":
		return append(bytes.Clone(data), ' ')
	}
	return data
}

// Copy the verified inputs into a private root. Change only the named file.
func damagedEvidence(t *testing.T, g *grant, damaged string) string {
	t.Helper()
	return damagedReportEvidence(t, g.root, g.report, g.ids, damaged)
}

func damagedReportEvidence(t *testing.T, source string, report []byte, ids proofIDs, damaged string) string {
	t.Helper()
	root := t.TempDir()
	doc := document(report).(object)
	changed := false
	copyFile := func(name string) {
		dst := filepath.Join(root, name)
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == damaged {
			data = append(data, ' ')
			changed = true
		}
		if os.MkdirAll(filepath.Dir(dst), 0700) != nil || os.WriteFile(dst, data, 0600) != nil {
			t.Fatal("proof copy")
		}
	}
	for path := range doc["components"].(object)["model_sha256"].(object) {
		copyFile(path)
	}
	copyFile("profiles/nft-input-ipv4-v1.json")
	copyFile(".work/" + ids.binding + ".antt")
	copyFile(".work/" + ids.certificate + ".antt")
	if !changed {
		t.Fatal("missing verified component", damaged)
	}
	return root
}

func checkDrift(t *testing.T, ctx context.Context, live LiveFiles, before, after liveReading, exact, counters []byte) {
	t.Helper()
	r := document(counters).(object)
	s := r["snapshot"].(object)
	if r["schema"] != "rattle-nft-approval/v2" || r["comparison"] != "monotone-counters/v1" ||
		unsigned(s["namespace"]) != before.Namespace || unsigned(s["generation"]) != live.Generation ||
		s["input_sha256"].(object)["running"] != digest(before.Listing) {
		t.Fatal("incomplete counter binding")
	}
	if _, err := VerifyLiveCounters(ctx, "..", live, 0, DefaultBudget); err == nil {
		t.Fatal("unbound namespace")
	}
	v1, err := VerifyLive(ctx, "..", live, DefaultBudget)
	if err != nil {
		t.Fatal(err)
	}
	if tx, e := v1.Consume(ctx, live, counters); e == nil || tx != nil {
		t.Fatal("v2 report authorized v1")
	}
	if tx, e := v1.Consume(ctx, live, v1.Report()); e == nil || tx != nil {
		t.Fatal("v1 cross-version retry")
	}

	for _, kind := range []string{
		"missing", "duplicate", "negative", "fractional", "overflow", "packets reset", "bytes decrease",
		"handle", "order", "predicate", "verdict", "table", "metadata", "format",
		"generation", "namespace", "namespace missing", "current", "candidate", "operator", "proof", "v1",
	} {
		t.Run(kind, func(t *testing.T) {
			grant, err := VerifyLiveCounters(ctx, "..", live, before.Namespace, DefaultBudget)
			if err != nil {
				t.Fatal(err)
			}
			report := grant.Report()
			ns := after.Namespace
			fresh := live
			fresh.Running = t.TempDir() + "/drift"
			listing := driftListing(t, after.Listing, kind)
			if err := os.WriteFile(fresh.Running, listing, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "handle", "order", "metadata", "format":
				batch, err := expectedBatch(oldPolicy(t, true))
				if err != nil || CheckReadback(batch, listing) != nil {
					t.Fatal("projection should still match", err)
				}
			case "namespace":
				ns++
			case "namespace missing":
				ns = 0
			case "generation":
				fresh.Generation++
			case "current", "candidate", "operator":
				path := map[string]*string{"current": &fresh.Current, "candidate": &fresh.Candidate, "operator": &fresh.Operator}[kind]
				input, err := os.ReadFile(*path)
				*path = t.TempDir() + "/changed"
				if err != nil || os.WriteFile(*path, append(input, ' '), 0600) != nil {
					t.Fatal("input mutation")
				}
			case "proof":
				grant.approval.root = damagedEvidence(t, grant.approval, ".work/"+grant.approval.ids.certificate+".antt")
			case "v1":
				report = exact
			}
			tx, _, err := grant.Consume(ctx, fresh, ns, report)
			if err == nil || tx != nil {
				t.Fatal("transaction returned on drift")
			}
			if kind == "proof" && err.Error() != "proof evidence changed" {
				t.Fatal("expected isolated proof failure", err)
			}
			if again, _, e := grant.Consume(ctx, live, before.Namespace, grant.Report()); e == nil || again != nil || e.Error() != "no unspent approval" {
				t.Fatal("failed grant not consumed", e)
			}
		})
	}
}
