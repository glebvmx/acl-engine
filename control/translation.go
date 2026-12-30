// SPDX-License-Identifier: Apache-2.0

package control

import (
	"math/big"
	"strings"
)

const natImports = profileImports + `from Rattle.check_acl.crate.proofs.Translation use
  Choice, All, dnat, snat, masquerade, redirect, translated, reply, is_dnat, check, cover, reject
`

type choice struct {
	original, translated, restored flow
	kind                           string
	target, port                   *big.Int
}

func unicast(x any) *big.Int {
	ip := parseAddr(x)
	require(ip.Is4() && !ip.IsMulticast() && !ip.IsUnspecified() && ip.String() != "255.255.255.255", "expected IPv4 unicast")
	return addrNumber(ip)
}
func reverse(p coords) coords { return coords{p[1], p[0], p[3], p[2]} }
func describe(p coords) object {
	return object{"src": asAddr(4, p[0]).String(), "dst": asAddr(4, p[1]).String(), "sport": p[2].Uint64(), "dport": p[3].Uint64()}
}
func (c choice) dnat() bool { return c.kind == "redirect" || c.kind == "dnat" }
func (c choice) term(name string) string {
	return format("abbrev pub %s : Choice\n%s = record { kind = %s; path = pair %d %d; return_path = pair %d %d; original = %s; address = %s; port = %s }\n",
		name, name, c.kind, c.original.i, c.original.o, c.restored.i, c.restored.o, c.original.packet(), c.target, c.port)
}

func mappings(v inventory, raw []byte) []choice {
	m := fields(document(raw), "exhaustive addresses flows")
	require(m["exhaustive"] == true, "incomplete bindings")
	addresses, ok := m["addresses"].(object)
	require(ok, "invalid interface addresses")
	local := map[int]*big.Int{}
	for k, value := range addresses {
		local[v.id("name:"+k)] = unicast(value)
	}
	rows := array(m["flows"])
	require(len(rows) > 0 && len(rows) <= 128, "invalid binding count")
	seen, replies := map[string]bool{}, map[string]bool{}
	var out []choice
	for _, item := range rows {
		r := fields(item, "iif oif protocol kind src dst sport dport targets")
		pick(r["protocol"], "tcp", "udp")
		pick(r["kind"], "snat", "dnat", "redirect", "masquerade")
		f := flow{f: 4, proto: str(r["protocol"]), i: v.id("name:" + str(r["iif"])), point: coords{unicast(r["src"]), unicast(r["dst"]), num(integer(r["sport"], 1, 65535)), num(integer(r["dport"], 1, 65535))}}
		kind := str(r["kind"])
		perTarget := kind == "dnat" && r["oif"] == nil
		if kind == "redirect" {
			require(r["oif"] == nil, "nonlocal redirect")
		} else if !perTarget {
			f.o = v.id("name:" + str(r["oif"]))
		}
		require(!seen[f.packet()], "duplicate original flow")
		seen[f.packet()] = true
		targets := array(r["targets"])
		require(len(targets) > 0 && len(targets)+len(out) <= 128, "invalid target count")
		for _, target := range targets {
			leg := f
			keys := "address port"
			if perTarget {
				keys += " oif"
			}
			pair := fields(target, keys, "return_path")
			if perTarget {
				leg.o = v.id("name:" + str(pair["oif"]))
			}
			c := choice{original: leg, translated: leg, restored: leg, kind: kind, target: unicast(pair["address"]), port: num(integer(pair["port"], 1, 65535))}
			if kind == "redirect" || kind == "masquerade" {
				id := f.o
				if kind == "redirect" {
					id = f.i
				}
				require(local[id] != nil && local[id].Cmp(c.target) == 0, "unresolved local address")
			}
			side := 0
			if c.dnat() {
				side = 1
			}
			c.translated.point[side] = c.target
			c.translated.point[side+2] = c.port
			c.restored.i, c.restored.o = leg.o, leg.i
			if raw, ok := pair["return_path"]; ok {
				require(kind != "redirect", "unexpected redirect return path")
				path := fields(raw, "iif oif")
				c.restored.i = v.id("name:" + str(path["iif"]))
				c.restored.o = v.id("name:" + str(path["oif"]))
			}
			c.restored.point = reverse(f.point)
			reply := f
			reply.point = reverse(c.translated.point)
			require(c.translated.packet() != f.packet() && !replies[reply.packet()], "ambiguous or identity mapping")
			replies[reply.packet()] = true
			out = append(out, c)
		}
	}
	for k := range seen {
		require(!replies[k], "reverse tuple collision")
	}
	return out
}

// After mappings has validated the document, read the original rows again.
// Emit one literal per target in source order, independently of the flattened
// choices and their generated names in both proof documents.
func bindChoices(v inventory, raw []byte) string {
	var source strings.Builder
	source.WriteString("abbrev source_choices : List Choice\nsource_choices = ")
	link := func(name any) int { return v.id("name:" + str(name)) }
	for _, item := range array(document(raw).(object)["flows"]) {
		row := item.(object)
		packet := format("record { src = %s; dst = %s; protocol = %d; sport = %d; dport = %d }",
			unicast(row["src"]), unicast(row["dst"]), stackNumbers[str(row["protocol"])],
			integer(row["sport"], 1, 65535), integer(row["dport"], 1, 65535))
		in := link(row["iif"])
		for _, entry := range array(row["targets"]) {
			target := entry.(object)
			out := 0 // Redirect has no egress interface.
			if row["oif"] != nil {
				out = link(row["oif"])
			} else if target["oif"] != nil {
				out = link(target["oif"])
			}
			backIn, backOut := out, in
			if path, ok := target["return_path"].(object); ok {
				backIn, backOut = link(path["iif"]), link(path["oif"])
			}
			source.WriteString(format("record { kind = %s; original = %s; path = pair %d %d; return_path = pair %d %d; address = %s; port = %d } ∷ ",
				str(row["kind"]), packet, in, out, backIn, backOut, unicast(target["address"]), integer(target["port"], 1, 65535)))
		}
	}
	source.WriteString("[]\npub choices_complete : submitted_choices ≡ source_choices\nchoices_complete = refl\n")
	return source.String()
}

func natProposal(d documents) proposal {
	v, pol := networkPolicies(d, false)
	choices := mappings(v, d["bindings"])
	var bad *forest
	info := object{"schema": "translation/v1", "choice_count": len(choices)}
outer:
	for i, c := range choices {
		for j, f := range []flow{c.translated, c.restored} {
			if bad = auditPoint(v, pol[0], f); bad != nil {
				info["choice"] = i
				info["reply"] = j == 1
				info["kind"] = c.kind
				info["dnat"] = c.dnat()
				info["original"] = describe(c.original.point)
				info["translated"] = describe(c.translated.point)
				info["reverse_input"] = describe(reverse(c.translated.point))
				info["restored"] = describe(c.restored.point)
				break outer
			}
		}
	}
	info["status"] = failed(bad != nil)
	info["violations"] = badDetails(bad)
	model := func(name string) string {
		inv, groups := networkPolicies(d, false)
		s := modelPrefix(groups[0], inv, name)
		var terms []string
		for n, c := range mappings(inv, d["bindings"]) {
			k := format("%s_binding_%d", name, n)
			terms = append(terms, k)
			s += c.term(k)
			for j, op := range []string{"translated", "reply"} {
				s += format("pub %s_%s : %s %s ≡ %s\n%s_%s = refl\n", k, op, op, k, []flow{c.translated, c.restored}[j].packet(), k, op)
			}
			s += format("pub %s_status : is_dnat %s.kind ≡ %t\n%s_status = refl\n", k, k, c.dnat(), k)
		}
		return s + format("abbrev pub %s_choices : List Choice\n%s_choices = %s\n", name, name, list(terms)) + modelHashes(d, name, "bindings", "candidate", "current", "operator")
	}
	proof := natImports + model("policy")
	claim := "approved"
	if bad != nil {
		op, path := "translated", "path"
		if info["reply"] == true {
			op, path = "reply", "return_path"
		}
		proof += bad.refute("policy", false) + format("pub exact : %s policy_binding_%d ≡ witness.packet\nexact = refl\npub path : context ≡ policy_binding_%d.%s\npath = refl\n", op, info["choice"], info["choice"], path) + "pub denied : All policy policy_choices → ⊥\ndenied = reject policy policy_choices refl\n"
		claim = "denied, witness, context"
	} else {
		proof += "pub approved : All policy policy_choices\napproved = cover policy policy_choices refl\n"
	}
	link := natImports + "from Rattle.check_acl.crate.proofs.Certificate use policy, policy_links, policy_zones, policy_choices, policy_hashes, " + claim + "\n" + model("submitted") + equalities("submitted", "policy", "", "_links", "_zones", "_choices", "_hashes")
	link += bindInventory(d["operator"], false)
	link += bindChoices(v, d["bindings"]) + modelConclusion(bad, "All submitted submitted_choices")
	return proposal{info, proof, link, analysisDeps["translation"]}
}
