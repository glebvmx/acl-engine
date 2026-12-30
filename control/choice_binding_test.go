// SPDX-License-Identifier: Apache-2.0

package control

import (
	"strings"
	"testing"
)

func TestChoiceBinding(t *testing.T) {
	for _, tc := range []struct {
		mode, model, item string
		input             documents
	}{
		{"translation", "policy", "binding", natDocs(t, "approved")},
		{"forwarding", "snapshot", "choice", splitForwarding(t)},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := modelCase(t, tc.mode, tc.input, "PASS")
			// Keep both lists identical, the declarations intact and every
			// listed choice safe. Only the source inventory should disagree.
			for _, change := range []struct {
				name string
				refs []int
			}{
				{"omit", []int{0}},
				{"duplicate", []int{0, 0}},
				{"swap", []int{1, 0}},
			} {
				t.Run(change.name, func(t *testing.T) {
					replace := func(doc, model string) string {
						start := model + "_choices = "
						ref := func(i int) string { return format("%s_%s_%d ∷ ", model, tc.item, i) }
						from, to := start+ref(0)+ref(1), start
						for _, i := range change.refs {
							to += ref(i)
						}
						if strings.Count(doc, from) != 1 {
							t.Fatal("expected one choice list", model)
						}
						return strings.Replace(doc, from, to, 1)
					}
					rejectProof(t, p, replace(p.claim, tc.model), replace(p.binding, "submitted"), "choices_complete")
				})
			}
		})
	}
}

func TestChoicePayloadBinding(t *testing.T) {
	// These source translations use the interface address. Switching the
	// kind preserves the packets, routes and verdicts, but changes the input.
	for _, tc := range []struct {
		mode  string
		input documents
	}{
		{"translation", natDocs(t, "approved")},
		{"forwarding", forwardDocs(t, "approved")},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := modelCase(t, tc.mode, tc.input, "PASS")
			replace := func(doc string) string {
				const from = "_2 = record { kind = snat;"
				if strings.Count(doc, from) != 1 {
					t.Fatal("expected one SNAT declaration")
				}
				return strings.Replace(doc, from, "_2 = record { kind = masquerade;", 1)
			}
			rejectProof(t, p, replace(p.claim), replace(p.binding), "choices_complete")
		})
	}
}
