// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"io"
	"maps"
	"net"
	"slices"
	"testing"
	"time"
)

// AnTT checks the policy for each supplied observation. Linux supplies the
// TCP connection state and direction, including the transition after SYN.
func trackingTCPDocs(t *testing.T) documents {
	empty := func() object {
		v := object{}
		for _, view := range trackingViews {
			v[view] = []object{}
		}
		return v
	}
	orig := fixtureRule("tcp", probeSource+"/32", loopback+"/32", 42004)
	orig["direction"], orig["iif"], orig["sport"] = "input", "name:lo", []int{44000, 44002}
	reply := maps.Clone(orig)
	reply["src"], reply["dst"] = orig["dst"], orig["src"]
	reply["sport"], reply["dport"] = orig["dport"], orig["sport"]
	deny := maps.Clone(orig)
	deny["action"] = "deny"
	management := empty()
	management["established_original"] = []object{orig}
	management["established_reply"] = []object{reply}
	old, next, forbidden := maps.Clone(management), maps.Clone(management), empty()
	old["new"], next["new"], forbidden["new"] = []object{orig}, []object{deny}, []object{orig}
	op := object{
		"interfaces": object{"lo": "LOCAL"}, "assumptions": document([]byte(trackingAssumptions)),
		"management": management, "exceptions": empty(), "forbidden": forbidden,
	}
	return documents{"current": encodeTest(t, old), "candidate": encodeTest(t, next), "operator": encodeTest(t, op)}
}

// Called only in TestKernelChild after it has verified its empty namespace.
func probeTrackingTCP(t *testing.T, ctx context.Context, run command) {
	run(nil, "ip", "link", "set", "lo", "up")
	v, views := networkPolicies(trackingTCPDocs(t), true)
	match := func(side int, view string, port int) bool {
		t.Helper()
		f := datagram(v.id("name:lo"), 0, probeSource, port, loopback, 42004)
		if view == "established_reply" {
			f = datagram(f.i, 0, loopback, 42004, probeSource, port)
		}
		f.proto = "tcp"
		w := views[slices.Index(trackingViews, view)].lookup(v, f)
		if w[side] == nil || w[side].index != 0 || len(violations(w)) != 0 {
			t.Fatal("unexpected tracking decision", view, side, port)
		}
		return w[side].allow
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(loopback), Port: 42004})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var client, server net.Conn
	for phase, side := range []int{0, 1, 0} {
		replace := ""
		if phase > 0 {
			replace = "delete table ip tracked\n"
		}
		verdict := []string{"accept", "drop"}[side]
		run([]byte(replace+format(`table ip tracked {
 chain gate {
  type filter hook input priority filter; policy drop;
  iifname "lo" ct state new ct direction original ip saddr 127.0.0.2 ip daddr 127.0.0.1 tcp sport 44000-44002 tcp dport 42004 counter %s comment "new"
  iifname "lo" ct state established ct direction original ip saddr 127.0.0.2 ip daddr 127.0.0.1 tcp sport 44000-44002 tcp dport 42004 counter accept comment "established_original"
  iifname "lo" ct state established ct direction reply ip saddr 127.0.0.1 ip daddr 127.0.0.2 tcp sport 42004 tcp dport 44000-44002 counter accept comment "established_reply"
  meta l4proto tcp counter drop comment "unexpected"
 }
}
`, verdict)), "nft", "-f", "-")
		before := counters(run)
		port := 44000 + phase
		allow := match(side, "new", port)
		dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(probeSource), Port: port}}
		c, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
		if c != nil {
			defer c.Close()
		}
		if allow != (side == 0) || (allow && err != nil) || (!allow && !expectedDrop(ctx, err)) {
			t.Fatal("new TCP connection", phase, port, allow, err)
		}
		after := counters(run)
		if len(after) != 4 || after["new"] <= before["new"] || after["unexpected"] != 0 {
			t.Fatal("wrong TCP handshake counter", phase, before, after)
		}
		if allow {
			if err := listener.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			peer, err := listener.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if peer.RemoteAddr().String() != c.LocalAddr().String() {
				t.Fatal("unexpected TCP peer", peer.RemoteAddr(), c.LocalAddr())
			}
			if phase == 0 {
				client, server = c, peer
			}
		}
		// Keep the first socket pair through both replacements. TCP ACKs
		// may add events, so check positive deltas in each direction.
		if !match(side, "established_original", 44000) || !match(side, "established_reply", 44000) {
			t.Fatal("model dropped the original session", phase)
		}
		for _, conn := range []net.Conn{client, server} {
			if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		exchange := func(tx, rx net.Conn, value byte) {
			t.Helper()
			if n, err := tx.Write([]byte{value}); n != 1 || err != nil {
				t.Fatal("TCP write", phase, n, err)
			}
			var got [1]byte
			if _, err := io.ReadFull(rx, got[:]); err != nil || got[0] != value {
				t.Fatal("TCP read", phase, got, err)
			}
		}
		exchange(client, server, byte(2*phase))
		exchange(server, client, byte(2*phase+1))
		end := counters(run)
		if end["established_original"] <= after["established_original"] ||
			end["established_reply"] <= after["established_reply"] ||
			end["new"] != after["new"] || end["unexpected"] != 0 {
			t.Fatal("wrong TCP data counters", phase, after, end)
		}
		t.Log("TCP phase", phase, "new", verdict, "existing session delivered in both directions", end)
	}
}
