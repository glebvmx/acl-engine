// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func TestProfileContext(t *testing.T) {
	const top = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	rule := func(in, out string) object {
		r := fixtureRule("udp", top+"/128", top+"/128", 65535)
		r["sport"], r["iif"], r["oif"] = []int{65535, 65535}, in, out
		return r
	}
	// The operator enumerates the exact permitted pairs independently of
	// the negated zone selectors. Absence must never satisfy !zone:WAN.
	policy := func(lan string) documents {
		name := "name:" + lan
		explicit := []object{
			rule("other", "name:wan0"), rule(name, "name:wan0"),
			rule("absent", "other"), rule("absent", name), rule(name, "absent"),
		}
		return documents{
			"current": []byte("[]"),
			"candidate": encodeTest(t, []object{
				rule("!zone:WAN", "name:wan0"), rule("absent", "!zone:WAN"), rule(name, "absent"),
			}),
			"operator": encodeTest(t, object{
				"interfaces": object{lan: "LAN", "wan0": "WAN"},
				"exceptions": explicit, "management": explicit, "forbidden": []object{},
			}),
		}
	}
	d := policy("lan0")
	modelCase(t, "profile", d, "PASS")
	v, views := networkPolicies(d, false)
	f := flow{f: 6, proto: "udp", point: coords{last(pow(128)), last(pow(128)), num(65535), num(65535)}}
	for _, tc := range []struct {
		in, out string
		index   int
	}{
		{"absent", "name:wan0", -1}, {"other", "name:wan0", 0},
		{"name:lan0", "name:wan0", 0}, {"name:wan0", "name:wan0", -1},
		{"absent", "other", 1}, {"absent", "name:lan0", 1},
		{"other", "absent", -1}, {"name:lan0", "absent", 2},
	} {
		f.i, f.o = v.id(tc.in), v.id(tc.out)
		got := views[0].lookup(v, f)[1]
		if tc.index < 0 && got != nil || tc.index >= 0 && (got == nil || !got.allow || got.index != tc.index) {
			t.Fatal(tc, winDecision(got))
		}
	}

	op := document(d["operator"]).(object)
	op["interfaces"] = object{"lan0": "WAN", "wan0": "LAN"}
	d["operator"] = encodeTest(t, op)
	p := modelCase(t, "profile", d, "FAIL")
	w := p.report["violations"].(object)["missing_management"].(object)
	if w["direction"] != "output" || w["iif"] != "absent" || w["oif"] != "name:lan0" ||
		w["family"] != 6 || w["protocol"] != "udp" || w["src"] != top || w["dst"] != top ||
		w["sport"] != uint64(65535) || w["dport"] != uint64(65535) {
		t.Fatal(w)
	}

	// Renaming changes the alphabetical slot. The stale name must fail
	// validation before the updated ACL can be checked.
	renamed := policy("zlan0")
	d["operator"] = renamed["operator"]
	rejectModel(t, "profile", d, DefaultBudget)
	modelCase(t, "profile", renamed, "PASS")
}
