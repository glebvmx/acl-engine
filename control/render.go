// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"math/bits"
)

// Project numeric proof inputs to nftables. decode checks the entire result
// against the separate, source-based projection in batch.go.
func render(rules []rule) ([]byte, error) {
	table := object{"family": "ip", "name": "rattle_acl"}
	chain := object{"family": "ip", "table": "rattle_acl", "name": "incoming", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}
	ops := []object{{"destroy": object{"table": table}}, {"add": object{"table": table}}, {"add": object{"chain": chain}}}
	add := func(expr ...object) {
		row := object{"family": "ip", "table": "rattle_acl", "chain": "incoming", "expr": expr}
		ops = append(ops, object{"add": object{"rule": row}})
	}
	field := func(proto, key string) object { return object{"payload": object{"protocol": proto, "field": key}} }
	test := func(left object, op string, right any) object {
		return object{"match": object{"left": left, "op": op, "right": right}}
	}
	cnt := object{"counter": nil}
	add(test(object{"&": []any{field("ip", "frag-off"), 16383}}, "!=", 0), cnt, object{"drop": nil})
	for _, r := range rules {
		var row []object
		for i, b := range r.bounds {
			proto := r.protocol
			var rhs any = b.lo
			if i < 2 {
				proto = "ip"
				rhs = address(b.lo)
				if b.end-b.lo > 1 {
					rhs = object{"prefix": object{"addr": rhs, "len": 33 - bits.Len64(b.end-b.lo)}}
				}
			} else if proto == "icmp" {
				row = append(row, test(field("ip", "protocol"), "==", 1))
				break
			} else if b.end-b.lo > 1 {
				rhs = object{"range": []uint64{b.lo, b.end - 1}}
			}
			row = append(row, test(field(proto, [4]string{"saddr", "daddr", "sport", "dport"}[i]), "==", rhs))
		}
		verdict := "drop"
		if r.permit {
			verdict = "accept"
		}
		add(append(row, cnt, object{verdict: nil})...)
	}
	add(cnt)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	err := enc.Encode(object{"nftables": ops})
	return buf.Bytes(), err
}
