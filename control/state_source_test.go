// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func TestOperatorInventory(t *testing.T) {
	// Interfaces may arrive in any order. Two links can share a zone.
	// Change both normalized modules, keeping decisions and hashes fixed.
	profile := documents{
		"current":   []byte("[]"),
		"candidate": []byte("[]"),
		"operator":  []byte(`{"interfaces":{"wan0":"WAN","lan0":"LAN"},"exceptions":[],"management":[],"forbidden":[]}`),
	}
	for _, tc := range []struct {
		mode, from, to, goal string
		input                documents
	}{
		{"profile", `_links = "lan0" ∷ "wan0"`, `_links = "wan0" ∷ "lan0"`, "inventory_links", profile},
		{"translation", "zones = 2 ∷ 3 ∷ []", "zones = 3 ∷ 2 ∷ []", "inventory_assignment", natDocs(t, "approved")},
		{"routing", `_zones = "LAN" ∷ "VPN" ∷ "WAN"`, `_zones = "LAN" ∷ "VPN2" ∷ "WAN"`, "inventory_zones", routeDocs(t, "primary")},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := modelCase(t, tc.mode, tc.input, "PASS")
			rejectProof(t, p, replaceRouteText(t, p.claim, tc.from, tc.to),
				replaceRouteText(t, p.binding, tc.from, tc.to), tc.goal)
		})
	}
}

func TestViewInventory(t *testing.T) {
	// The rules use names, so swapping the zone IDs in a single view
	// leaves the winning rules intact. Even an unused view must agree.
	check := func(t *testing.T, p proposal, view string) {
		t.Helper()
		prefix := "_" + view + " = record {\n  zones = "
		from, to := prefix+"2 ∷ 3 ∷ []", prefix+"3 ∷ 2 ∷ []"
		rejectProof(t, p, replaceRouteText(t, p.claim, from, to),
			replaceRouteText(t, p.binding, from, to), "inventory_"+view)
	}
	d := docsFor(t, "tracking", "tracking-current", "tracking-approved", "tracking-operator")
	tracked := modelCase(t, "tracking", d, "PASS")
	for _, view := range trackingViews {
		t.Run(view, func(t *testing.T) {
			check(t, tracked, view)
		})
	}
	t.Run("forwarding-invalid", func(t *testing.T) {
		check(t, modelCase(t, "forwarding", forwardDocs(t, "rejected"), "FAIL"), "invalid")
	})
}
