// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"os/exec"
	"testing"
)

// The wire executable returns 255 if any of its exact action, validity or
// index checks fail. Mirror the boundary and shadowed-invalid cases in Go.
func TestSharedClassifier(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the checked Rattle wire probe")
	}
	err := exec.CommandContext(context.Background(), "../bazel-bin/wire/wire_probe").Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 70 {
		t.Fatal("Rattle consumer", err)
	}
	const anyIP = "0.0.0.0/0"
	const topIP = "255.255.255.255/32"
	u := fixtureRule("udp", topIP, anyIP, 65535)
	u["action"] = "deny"
	u["sport"] = []int{0, 0}
	tcp := fixtureRule("tcp", anyIP, topIP, 0)
	tcp["sport"] = []int{65535, 65535}
	ping := object{"action": "permit", "protocol": "icmp", "src": anyIP, "dst": anyIP}
	p, err := parsePolicies(snapshot{current: []byte("[]"), candidate: encodeTest(t, []object{u, tcp, ping})}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		proto  string
		at     point
		action string
		index  int
	}{
		{"udp", point{0xffffffff, 0, 0, 65535}, "deny", 0},
		{"tcp", point{0, 0xffffffff, 65535, 0}, "permit", 1},
		{"icmp", point{}, "permit", 2},
		{"tcp", point{0, 1, 65535, 0}, "deny", -1},
	} {
		d := decision(p.classify(c.proto, c.at)[1])
		if d.Action != c.action || c.index < 0 && d.Index != nil || c.index >= 0 && (d.Index == nil || *d.Index != c.index) {
			t.Fatal(c, d)
		}
	}
	if domain("icmp").contains(point{0, 0, 0, 1}) {
		t.Fatal("nonzero ICMP port")
	}
	first := fixtureRule("tcp", anyIP, anyIP, 0)
	first["dport"] = []int{0, 65535}
	second := fixtureRule("tcp", anyIP, anyIP, 0)
	second["dport"] = []int{0, 65535}
	for _, actions := range [][2]string{{"permit", "deny"}, {"deny", "permit"}} {
		first["action"], second["action"] = actions[0], actions[1]
		p, err := parsePolicies(snapshot{current: []byte("[]"), candidate: encodeTest(t, []object{first, second})}, true)
		if err != nil {
			t.Fatal(err)
		}
		d := decision(p.classify("tcp", point{})[1])
		if d.Action != actions[0] || d.Index == nil || *d.Index != 0 {
			t.Fatal(d)
		}
	}
	first["action"], second["action"], second["dst"] = "permit", "deny", "0.0.0.0/33"
	if _, err := parsePolicies(snapshot{current: []byte("[]"), candidate: encodeTest(t, []object{first, second})}, true); err == nil {
		t.Fatal("invalid prefix in shadowed rule")
	}
}
