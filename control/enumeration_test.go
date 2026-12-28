// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"math/rand"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
)

// This oracle uses netip and inclusive ranges, independently of numeric boxes,
// cuts and the proof generator. Every permitted packet is in the small domain.
func TestSmallEnumeration(t *testing.T) {
	rng := rand.New(rand.NewSource(20261227))
	cidr := func() string { return format("0.0.0.%d/%d", rng.Intn(4), 30+rng.Intn(3)) }
	ports := func() []int { a, b := rng.Intn(4), rng.Intn(4); return []int{min(a, b), max(a, b)} }
	type tuple struct {
		proto, src, dst string
		sport, dport    int
	}
	direct := func(rows []object, x tuple) Decision {
		for i, r := range rows {
			if r["protocol"] != x.proto || !netip.MustParsePrefix(str(r["src"])).Contains(netip.MustParseAddr(x.src)) || !netip.MustParsePrefix(str(r["dst"])).Contains(netip.MustParseAddr(x.dst)) {
				continue
			}
			if x.proto != "icmp" {
				a, b := r["sport"].([]int), r["dport"].([]int)
				if x.sport < a[0] || x.sport > a[1] || x.dport < b[0] || x.dport > b[1] {
					continue
				}
			}
			return Decision{str(r["action"]), &i}
		}
		return Decision{Action: "deny"}
	}
	for trial := 0; trial < 24; trial++ {
		var lists [5][]object
		for j := range lists {
			lists[j] = make([]object, rng.Intn(7))
			for i := range lists[j] {
				row := object{"src": cidr(), "dst": cidr(), "protocol": protocols[rng.Intn(3)], "action": []string{"permit", "deny"}[rng.Intn(2)]}
				if row["protocol"] != "icmp" {
					row["sport"], row["dport"] = ports(), ports()
				}
				lists[j][i] = row
			}
		}
		s := snapshot{current: encodeTest(t, lists[0]), candidate: encodeTest(t, lists[1]), operator: encodeTest(t, object{"exceptions": lists[2], "management": lists[3], "forbidden": lists[4]})}
		policies, e := parsePolicies(s, false)
		if e != nil {
			t.Fatal(e)
		}
		d, e := compare(context.Background(), policies, DefaultBudget)
		if e != nil {
			t.Fatal(e)
		}
		added, removed := 0, 0
		want := map[string]map[tuple]bool{}
		for _, proto := range protocols {
			n := 4
			if proto == "icmp" {
				n = 1
			}
			for a := range 4 {
				for b := range 4 {
					for sp := range n {
						for dp := range n {
							x := tuple{proto, format("0.0.0.%d", a), format("0.0.0.%d", b), sp, dp}
							var allow [5]bool
							for j, rows := range lists {
								allow[j] = direct(rows, x).Action == "permit"
							}
							if !allow[0] && allow[1] {
								added++
							}
							if allow[0] && !allow[1] {
								removed++
							}
							for key, hit := range map[string]bool{"unauthorized": allow[1] && !allow[0] && !allow[2], "missing_management": allow[3] && !allow[1], "isolation_violation": allow[1] && allow[4]} {
								if hit {
									if want[key] == nil {
										want[key] = map[tuple]bool{}
									}
									want[key][x] = true
								}
							}
						}
					}
				}
			}
		}
		if d.Added != strconv.Itoa(added) || d.Removed != strconv.Itoa(removed) || d.Equivalent != (added+removed == 0) || len(want) != len(d.Violations) {
			t.Fatal(trial, added, removed, d)
		}
		for k, w := range d.Violations {
			x := tuple{w.Protocol, w.Src, w.Dst, int(w.Sport), int(w.Dport)}
			if !want[k][x] || !reflect.DeepEqual(w.Previous, direct(lists[0], x)) || !reflect.DeepEqual(w.Candidate, direct(lists[1], x)) {
				t.Fatal(trial, k, w)
			}
		}
	}
}
