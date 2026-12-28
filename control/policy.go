// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	MaxRules      = 1024
	DefaultBudget = 1_000_000
	MaxBudget     = 10_000_000
	ipEnd         = 1 << 32
	portEnd       = 1 << 16
)

var protocols = [...]string{"tcp", "udp", "icmp"}
var numbers = map[string]int{"tcp": 6, "udp": 17, "icmp": 1}
var names = [...]string{"current", "candidate", "exceptions", "management", "forbidden"}
var reasons = [...]string{"unauthorized", "missing_management", "isolation_violation"}

type interval struct{ lo, end uint64 }
type box [4]interval
type point [4]uint64
type rule struct {
	protocol string
	index    int
	permit   bool
	bounds   box
}
type policies [5][]rule
type winners [5]*rule

func domain(proto string) box {
	ports := uint64(portEnd)
	if proto == "icmp" {
		ports = 1
	}
	return box{{0, ipEnd}, {0, ipEnd}, {0, ports}, {0, ports}}
}
func (b box) corner() point { return point{b[0].lo, b[1].lo, b[2].lo, b[3].lo} }
func (b box) contains(p point) bool {
	for i, x := range p {
		if x < b[i].lo || x >= b[i].end {
			return false
		}
	}
	return true
}
func (p policies) size() int {
	n := 0
	for _, g := range p {
		n += len(g)
	}
	return n
}
func (p policies) selectRules(test func(*rule) bool) policies {
	var out policies
	for i, g := range p {
		for j := range g {
			if test(&g[j]) {
				out[i] = append(out[i], g[j])
			}
		}
	}
	return out
}
func (p policies) first() (w winners) {
	for i, g := range p {
		if len(g) > 0 {
			w[i] = &g[0]
		}
	}
	return
}
func (p policies) classify(proto string, at point) (w winners) {
	for i, g := range p {
		for j := range g {
			r := &g[j]
			if r.protocol == proto && r.bounds.contains(at) {
				w[i] = r
				break
			}
		}
	}
	return
}
func allows(r *rule) bool { return r != nil && r.permit }
func (w winners) violations() [3]bool {
	a, b := allows(w[0]), allows(w[1])
	return [3]bool{b && !a && !allows(w[2]), allows(w[3]) && !b, b && allows(w[4])}
}
func address(v uint64) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(v))
	return netip.AddrFrom4(b).String()
}

// A pure JSON preflight is required before decoding into maps. encoding/json
// would otherwise collapse duplicate keys and accept case-folded struct fields.
func checkJSON(data []byte) error { return checkDocument(data, 5) }
func checkDocument(data []byte, maxDepth int) error {
	return sizedDocument(data, maxDepth, 1<<20)
}
func sizedDocument(data []byte, maxDepth, limit int) error {
	if len(data) > limit || !utf8.Valid(data) {
		return errors.New("expected bounded UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > maxDepth {
			return errors.New("nested policy value")
		}
		tok, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		var keys map[string]bool
		if delim == '{' {
			keys = make(map[string]bool)
		}
		for d.More() {
			if keys != nil {
				key, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := key.(string)
				if !ok || keys[s] {
					return errors.New("duplicate or invalid JSON key")
				}
				keys[s] = true
			}
			if err := value(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func block(value string) (interval, error) {
	text, width, ok := strings.Cut(value, "/")
	addr, e := netip.ParseAddr(text)
	n, err := strconv.Atoi(width)
	if !ok || e != nil || !addr.Is4() || err != nil || len(width) > 2 || strings.Trim(width, "0123456789") != "" || n < 0 || n > 32 {
		return interval{}, errors.New("invalid IPv4 CIDR")
	}
	b := addr.As4()
	size := uint64(1) << (32 - n)
	start := uint64(binary.BigEndian.Uint32(b[:])) & ^(size - 1)
	return interval{start, start + size}, nil
}
func ports(raw json.RawMessage) (interval, error) {
	var pair []*uint16
	if json.Unmarshal(raw, &pair) != nil || len(pair) != 2 || pair[0] == nil || pair[1] == nil || *pair[0] > *pair[1] {
		return interval{}, errors.New("invalid port interval")
	}
	return interval{uint64(*pair[0]), uint64(*pair[1]) + 1}, nil
}
func parseRule(fields map[string]json.RawMessage, index int) (rule, error) {
	var r rule
	r.index = index
	var act, src, dst string
	for k, v := range map[string]*string{"action": &act, "protocol": &r.protocol, "src": &src, "dst": &dst} {
		if json.Unmarshal(fields[k], v) != nil {
			return r, errors.New("missing or invalid text field")
		}
	}
	if numbers[r.protocol] == 0 || (act != "permit" && act != "deny") {
		return r, errors.New("unsupported protocol or action")
	}
	r.permit = act == "permit"
	r.bounds = domain(r.protocol)
	for i, v := range []string{src, dst} {
		b, err := block(v)
		if err != nil {
			return r, err
		}
		r.bounds[i] = b
	}
	count := 4
	if r.protocol != "icmp" {
		count = 6
		for i, k := range []string{"sport", "dport"} {
			b, err := ports(fields[k])
			if err != nil {
				return r, err
			}
			r.bounds[i+2] = b
		}
	}
	if len(fields) != count {
		return r, errors.New("unsupported fields")
	}
	return r, nil
}
func parsePolicies(s snapshot, equiv bool) (policies, error) {
	var out policies
	docs := [5]json.RawMessage{s.current, s.candidate}
	for _, b := range docs[:2] {
		if err := checkJSON(b); err != nil {
			return out, err
		}
	}
	if equiv {
		docs[2] = []byte("[]")
		docs[3] = s.current
		docs[4] = []byte("[]")
	} else {
		if err := checkJSON(s.operator); err != nil {
			return out, err
		}
		var guard map[string]json.RawMessage
		if json.Unmarshal(s.operator, &guard) != nil || len(guard) != 3 {
			return out, errors.New("invalid operator policy")
		}
		for i, k := range names[2:] {
			docs[i+2] = guard[k]
		}
	}
	for i, data := range docs {
		var rows []map[string]json.RawMessage
		if json.Unmarshal(data, &rows) != nil || rows == nil || len(rows) > MaxRules {
			return out, fmt.Errorf("invalid %s ACL", names[i])
		}
		for j, row := range rows {
			r, err := parseRule(row, j)
			if err != nil {
				return out, fmt.Errorf("%s rule %d: %w", names[i], j, err)
			}
			out[i] = append(out[i], r)
		}
	}
	return out, nil
}
