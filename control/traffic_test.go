// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

const loopback = "127.0.0.1"

func TestTraffic(t *testing.T) {
	if testing.Short() {
		t.Skip("requires the local checker and fresh Linux namespaces")
	}
	const host = loopback + "/32"
	const local = "127.0.0.0/8"
	const guest = "127.0.0.3/32"
	var rows []object
	for _, proto := range []string{"tcp", "udp", "icmp"} {
		deny := fixtureRule(proto, guest, host, 42004)
		deny["action"] = "deny"
		permit := fixtureRule(proto, local, host, 42004)
		reply := fixtureRule(proto, host, local, 42004)
		reply["sport"], reply["dport"] = reply["dport"], reply["sport"]
		if proto == "icmp" {
			for _, r := range []object{deny, permit, reply} {
				delete(r, "sport")
				delete(r, "dport")
			}
		}
		rows = append(rows, deny, permit, reply)
	}
	files := exampleFiles(t)
	for path, doc := range map[string]any{files.Candidate: rows, files.Operator: object{"management": []object{}, "forbidden": []object{}, "exceptions": rows}} {
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	a, err := Verify(ctx, "..", files)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.Transaction(files)
	if err != nil {
		t.Fatal(err)
	}
	exerciseKernel(t, ctx, tx, files, true)
	for _, mode := range []string{"exact", "counters"} {
		t.Run("live-"+mode, func(t *testing.T) {
			runWriter(t, writerSetup{Events: mode})
		})
	}
}

func expectedDrop(ctx context.Context, err error) bool {
	var timeout net.Error
	return ctx.Err() == nil && errors.As(err, &timeout) && timeout.Timeout()
}

func trafficTCP(t *testing.T, ctx context.Context, tcp *net.TCPListener, source string, sport int) bool {
	t.Helper()
	d := net.Dialer{Timeout: 500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source), Port: sport}}
	c, err := d.DialContext(ctx, "tcp4", loopback+":42004")
	if err != nil {
		if !expectedDrop(ctx, err) {
			t.Fatal(err)
		}
		return false
	}
	defer c.Close()
	tcp.SetDeadline(time.Now().Add(time.Second))
	peer, err := tcp.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	return peer.RemoteAddr().(*net.TCPAddr).IP.Equal(net.ParseIP(source))
}

func trafficICMP(t *testing.T, ctx context.Context, source string) bool {
	t.Helper()
	err := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", "1", "-I", source, loopback).Run()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		t.Fatal(err)
	}
	return err == nil
}

// Only TestKernelChild calls this after checking namespace isolation,
// atomic failure, installation and readback of the exact approved batch.
func sendTraffic(t *testing.T, ctx context.Context, list func() []byte) {
	if err := exec.CommandContext(ctx, "ip", "link", "set", "lo", "up").Run(); err != nil {
		t.Fatal(err)
	}
	dest := net.ParseIP(loopback)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: dest, Port: 42004})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: dest, Port: 42004})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	count := func(idx int) uint64 { return packetCount(t, list, idx) }
	for i, source := range []string{"127.0.0.2", "127.0.0.3"} {
		want := i == 0
		for j, proto := range protocols {
			idx := j*3 + 1 - i
			before := count(idx)
			var ok bool
			switch proto {
			case "tcp":
				ok = trafficTCP(t, ctx, tcp, source, 0)
			case "udp":
				c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(source)}, udp.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.Write([]byte("acl")); err != nil {
					t.Fatal(err)
				}
				c.Close()
				udp.SetDeadline(time.Now().Add(500 * time.Millisecond))
				var buf [3]byte
				n, peer, err := udp.ReadFromUDP(buf[:])
				if err == nil {
					ok = n == 3 && string(buf[:]) == "acl" && peer.IP.Equal(net.ParseIP(source))
				} else if !expectedDrop(ctx, err) {
					t.Fatal(err)
				}
			case "icmp":
				ok = trafficICMP(t, ctx, source)
			}
			if ok != want || count(idx) <= before {
				t.Fatalf("%s from %s got %v, expected %v at rule %d", proto, source, ok, want, idx)
			}
			t.Logf("%s from %s allowed=%t rule=%d", proto, source, ok, idx)
		}
	}
}

func packetCount(t *testing.T, list func() []byte, idx int) uint64 {
	t.Helper()
	var table struct {
		Ops []struct {
			Rule struct {
				Expr []struct{ Counter *struct{ Packets uint64 } }
			}
		} `json:"nftables"`
	}
	if err := json.Unmarshal(list(), &table); err != nil {
		t.Fatal(err)
	}
	if idx < 0 || idx >= len(table.Ops)-4 {
		t.Fatal("invalid counter index", idx)
	}
	for _, expr := range table.Ops[4+idx].Rule.Expr {
		if expr.Counter != nil {
			return expr.Counter.Packets
		}
	}
	t.Fatal("missing counter")
	return 0
}
