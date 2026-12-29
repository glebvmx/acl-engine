// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecutionContext(t *testing.T) {
	h := hookProbe{4, "forward", lanIP, wanIP, "name:lan0", "name:wan0", 42000}
	d := h.docs(t)
	snapshot := document(d["snapshot"]).(object)
	chains := array(snapshot["chains"])
	// File order is the reverse of execution order for the two forward
	// bases. Exercise both ends of the signed priority range.
	chains[0].(object)["priority"] = 1<<31 - 1
	chains[3].(object)["priority"] = -1 << 31
	d["snapshot"] = encodeTest(t, snapshot)
	p := modelCase(t, "execution", d, "MATCH")
	trace := p.report["trace"].([]object)
	checkHookTrace(t, h, str(p.report["verdict"]), trace)
	if trace[1]["priority"] != -1<<31 || trace[2]["priority"] != 1<<31-1 ||
		trace[5]["base"] != "late" || trace[5]["rule"] != nil {
		t.Fatal(trace)
	}

	// The jump into inspect is followed by a goto into finish. Returning
	// from finish must skip inspect.1 and reach the late base policy.
	// Both accept, so a verdict comparison alone cannot detect the swap.
	prog, packet := parseProgram(d)
	_, events := prog.evaluate(packet)
	_, ids := prog.normalize(d, packet, "model")
	traceTerm := func() string {
		t.Helper()
		var numbers []int
		for _, e := range events {
			id, ok := ids[e]
			if !ok {
				t.Fatal("missing event", e)
			}
			numbers = append(numbers, id)
		}
		return "trace = " + intsTerm(numbers)
	}
	original := traceTerm()
	events[5] = event{"late", "inspect", 1}
	trace[5], _ = prog.describe(events[5])
	forged := traceTerm()
	if trace[5]["op"] != "accept" || original == forged ||
		strings.Count(p.claim, original) != 2 || strings.Count(p.binding, original) != 2 {
		t.Fatal("expected a distinct accepting trace in both proof modules")
	}
	rejectProof(t, p, strings.ReplaceAll(p.claim, original, forged),
		strings.ReplaceAll(p.binding, original, forged), "observed")
	if testing.Short() {
		return
	}
	dir := t.TempDir()
	save := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	paths := []string{save("snapshot", d["snapshot"]), save("query", d["query"])}
	report := save("report", encodeTest(t, p.report))
	status, err := Recheck(context.Background(), "..", "execution", paths, report, DefaultBudget)
	if status != "" || err == nil || err.Error() != "report differs from fresh verification" {
		t.Fatal("expected a trace mismatch", status, err)
	}
}
