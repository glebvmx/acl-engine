// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

type object = map[string]any

// Reconstruct the one canonical v1 transaction from the very bytes hashed
// before Verify. Never submit this reconstruction or accept arbitrary nft JSON.
func expectedBatch(candidate []byte) ([]byte, error) {
	var rules []struct {
		Action, Protocol, Src, Dst string
		Sport, Dport               []uint16
	}
	decoder := json.NewDecoder(bytes.NewReader(candidate))
	decoder.DisallowUnknownFields()
	if !json.Valid(candidate) || decoder.Decode(&rules) != nil || rules == nil || len(rules) > 1024 {
		return nil, errors.New("invalid candidate ACL")
	}
	table := object{"family": "ip", "name": "rattle_acl"}
	chain := object{"family": "ip", "table": "rattle_acl", "name": "incoming",
		"type": "filter", "hook": "input", "prio": 0, "policy": "drop"}
	commands := []object{
		{"destroy": object{"table": table}}, {"add": object{"table": table}}, {"add": object{"chain": chain}},
	}
	emit := func(expr []object) {
		rule := object{"family": "ip", "table": "rattle_acl", "chain": "incoming", "expr": expr}
		commands = append(commands, object{"add": object{"rule": rule}})
	}
	payload := func(proto, field string) object {
		return object{"payload": object{"protocol": proto, "field": field}}
	}
	match := func(proto, field string, rhs any) object {
		return object{"match": object{"op": "==", "left": payload(proto, field), "right": rhs}}
	}
	counter := object{"counter": nil}
	mask := object{"&": []any{payload("ip", "frag-off"), 0x3fff}}
	emit([]object{{"match": object{"op": "!=", "left": mask, "right": 0}}, counter, {"drop": nil}})
	for _, r := range rules {
		var expr []object
		for i, cidr := range []string{r.Src, r.Dst} {
			addr, width, ok := strings.Cut(cidr, "/")
			ip, err := netip.ParseAddr(addr)
			n, widthErr := strconv.Atoi(width)
			if !ok || err != nil || !ip.Is4() || widthErr != nil || len(width) > 2 ||
				strings.Trim(width, "0123456789") != "" || n < 0 || n > 32 {
				return nil, errors.New("invalid IPv4 prefix")
			}
			var value any = ip.String()
			if n != 32 {
				base := netip.PrefixFrom(ip, n).Masked().Addr()
				value = object{"prefix": object{"addr": base.String(), "len": n}}
			}
			expr = append(expr, match("ip", [2]string{"saddr", "daddr"}[i], value))
		}
		switch r.Protocol {
		case "icmp":
			if r.Sport != nil || r.Dport != nil {
				return nil, errors.New("ICMP cannot have ports")
			}
			expr = append(expr, match("ip", "protocol", 1))
		case "tcp", "udp":
			for i, pair := range [][]uint16{r.Sport, r.Dport} {
				if len(pair) != 2 || pair[0] > pair[1] {
					return nil, errors.New("invalid port interval")
				}
				var value any = pair[0]
				if pair[0] != pair[1] {
					value = object{"range": pair}
				}
				expr = append(expr, match(r.Protocol, [2]string{"sport", "dport"}[i], value))
			}
		default:
			return nil, errors.New("unsupported protocol")
		}
		if r.Action != "permit" && r.Action != "deny" {
			return nil, errors.New("unsupported action")
		}
		verdict := "drop"
		if r.Action == "permit" {
			verdict = "accept"
		}
		emit(append(expr, counter, object{verdict: nil}))
	}
	emit([]object{counter})
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	// nft uses a literal ampersand for the fragment mask.
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(object{"nftables": commands})
	return out.Bytes(), err
}
