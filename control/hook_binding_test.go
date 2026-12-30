// SPDX-License-Identifier: Apache-2.0

package control

import (
	"strings"
	"testing"
)

func TestHookBinding(t *testing.T) {
	// Both policies accept unconditionally. Neither the verdict nor the
	// numeric event trace depends on the port or the priority values.
	d := documents{
		"snapshot": []byte(`{"interfaces":{},"chains":[
			{"name":"late","family":"inet","hook":"input","priority":1,"policy":"accept","rules":[]},
			{"name":"early","family":"inet","hook":"input","priority":-1,"policy":"accept","rules":[]}]}`),
		"query": []byte(`{"iif":"other","oif":"absent","src":"192.0.2.2","dst":"192.0.2.1",
			"protocol":"udp","sport":43000,"dport":42000,"expected":"accept"}`),
	}
	p := modelCase(t, "execution", d, "MATCH")
	trace := p.report["trace"].([]object)
	if p.report["verdict"] != "accept" || len(trace) != 2 || trace[0]["base"] != "early" || trace[1]["base"] != "late" {
		t.Fatal(p.report)
	}
	replace := func(doc, from, to string) string {
		t.Helper()
		if strings.Count(doc, from) != 1 {
			t.Fatal("expected one occurrence of", from)
		}
		return strings.Replace(doc, from, to, 1)
	}
	t.Run("order", func(t *testing.T) {
		// Raise the first priority from -1 to +2 in both schedules and the source check,
		// leaving the two events in place. Only strict ordering fails.
		const from, to = "priority = 2147483647;", "priority = 2147483650;"
		if strings.Count(p.binding, from) != 2 {
			t.Fatal("expected submitted schedule and source projection")
		}
		rejectProof(t, p, replace(p.claim, from, to), strings.ReplaceAll(p.binding, from, to), "sorted")
	})
	t.Run("packet", func(t *testing.T) {
		rejectProof(t, p, p.claim, replace(p.binding, "dport = 42000", "dport = 42001"), "bound_packet")
	})
	t.Run("query_bytes", func(t *testing.T) {
		d["query"] = append(d["query"], '\n')
		other := modelCase(t, "execution", d, "MATCH")
		rejectProof(t, p, p.claim, other.binding, "bound_hashes")
	})
}
