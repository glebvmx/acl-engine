// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type command func([]byte, ...string) []byte

const lanIP = "192.0.2.2"
const wanIP = "198.51.100.2"
const msg = "acl"

func udpSocket(t *testing.T, host string, port int) *net.UDPConn {
	t.Helper()
	addr := netip.MustParseAddrPort(net.JoinHostPort(host, strconv.Itoa(port)))
	c, e := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func sendUDP(t *testing.T, c *net.UDPConn, dst string, port int) {
	t.Helper()
	if _, e := c.WriteToUDPAddrPort([]byte(msg), netip.AddrPortFrom(netip.MustParseAddr(dst), uint16(port))); e != nil {
		t.Fatal(e)
	}
}
func receiveUDP(t *testing.T, c *net.UDPConn) string {
	t.Helper()
	if e := c.SetReadDeadline(time.Now().Add(400 * time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	var buf [64]byte
	n, peer, e := c.ReadFromUDPAddrPort(buf[:])
	if errors.Is(e, os.ErrDeadlineExceeded) {
		return ""
	}
	if e != nil || string(buf[:n]) != msg {
		t.Fatal("datagram", peer, e)
	}
	return peer.String()
}
func packetSource(host string, port int, ok bool) string {
	if !ok {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
func localUDP(t *testing.T, src string, sport int, dst string, port int) string {
	c := udpSocket(t, src, sport)
	defer c.Close()
	l := udpSocket(t, dst, port)
	defer l.Close()
	sendUDP(t, c, dst, port)
	return receiveUDP(t, l)
}

type request struct {
	Op    string
	Port  int
	Dst   string
	Dport int
}
type endpoint func(request) string

// Persistent sockets let conntrack and NAT observe replies on the same tuple.
func serveEndpoint(t *testing.T, run command, ns, subnet string) {
	if subnet != "192.0.2" && subnet != "198.51.100" {
		t.Fatal("unknown endpoint")
	}
	enc, dec := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	var start string
	if enc.Encode(ns) != nil || dec.Decode(&start) != nil || (start != "start" && start != "split" && start != "hooks") {
		t.Fatal("endpoint setup")
	}
	host := subnet + ".2"
	run(nil, "ip", "addr", "add", host+"/24", "dev", "edge")
	run(nil, "ip", "link", "set", "edge", "up")
	run(nil, "ip", "route", "add", "default", "via", subnet+".1")
	if start == "split" {
		alternate := "10.0.1.2"
		if host == wanIP {
			alternate = "203.0.113.2"
		}
		run(nil, "ip", "addr", "add", alternate+"/24", "dev", "alt")
		run(nil, "ip", "link", "set", "alt", "up")
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/alt/rp_filter", []byte("2\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ports := map[int]*net.UDPConn{}
	ip6Ports := map[int]*net.UDPConn{}
	if start == "hooks" {
		prefix := lan6
		if host == wanIP {
			prefix = wan6
		}
		run(nil, "ip", "-6", "addr", "add", prefix+"2/64", "dev", "edge", "nodad")
		run(nil, "ip", "-6", "route", "add", "default", "via", prefix+"1", "dev", "edge")
		for _, port := range []int{42000, 42001, 43000} {
			ip6Ports[port] = udpSocket(t, prefix+"2", port)
			defer ip6Ports[port].Close()
		}
	}
	for _, port := range []int{42000, 42001, 43000} {
		bind := host
		if start == "split" && host == wanIP && port == 42001 {
			bind = "203.0.113.2"
		}
		ports[port] = udpSocket(t, bind, port)
		defer ports[port].Close()
	}
	if enc.Encode("ready") != nil {
		t.Fatal("endpoint handshake")
	}
	for {
		var r request
		if e := dec.Decode(&r); e == io.EOF {
			return
		} else if e != nil {
			t.Fatal(e)
		}
		c := ports[r.Port]
		if r.Op == "send6" || r.Op == "read6" {
			c = ip6Ports[r.Port]
			r.Op = strings.TrimSuffix(r.Op, "6")
		}
		if c == nil {
			t.Fatal("unknown port")
		}
		result := "ok"
		switch r.Op {
		case "close":
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		case "reopen":
			ports[r.Port] = udpSocket(t, host, r.Port)
			defer ports[r.Port].Close()
		case "read":
			result = receiveUDP(t, c)
		case "send":
			sendUDP(t, c, r.Dst, r.Dport)
		default:
			t.Fatal("endpoint operation")
		}
		if enc.Encode(result) != nil {
			t.Fatal("endpoint reply")
		}
	}
}

func startEndpoint(t *testing.T, ctx context.Context, run command, link, subnet, mode string) endpoint {
	t.Helper()
	parent, e := os.Readlink("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, "unshare", "--net", "--", exe, "-test.run=^TestKernelChild$")
	cmd.Env = append(os.Environ(), "ACL_TEST_PARENT="+parent, "ACL_TEST_ENDPOINT="+subnet)
	cmd.Stderr = os.Stderr
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		in.Close()
		io.Copy(io.Discard, out)
		if err := cmd.Wait(); err != nil {
			t.Error(link, err)
		}
	})
	enc, dec := json.NewEncoder(in), json.NewDecoder(out)
	next := func() string {
		t.Helper()
		var reply string
		if e := dec.Decode(&reply); e != nil {
			t.Fatal(link, e)
		}
		return reply
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	ns := next()
	if real, e := os.Readlink("/proc/" + pid + "/ns/net"); e != nil || ns == parent || real != ns {
		t.Fatal("endpoint isolation", ns, e)
	}
	run(nil, "ip", "link", "add", link, "type", "veth", "peer", "name", "edge")
	run(nil, "ip", "link", "set", "edge", "netns", pid)
	run(nil, "ip", "addr", "add", subnet+".1/24", "dev", link)
	run(nil, "ip", "link", "set", link, "up")
	start := "start"
	if mode == "execution" {
		start = "hooks"
		prefix := lan6
		if link == "wan0" {
			prefix = wan6
		}
		run(nil, "ip", "-6", "addr", "add", prefix+"1/64", "dev", link, "nodad")
	}
	if mode == "split0" || mode == "split1" {
		start = "split"
		extra, address := "lan1", "10.0.1.1/24"
		if link == "wan0" {
			extra, address = "wan1", "203.0.113.1/24"
		}
		run(nil, "ip", "link", "add", extra, "type", "veth", "peer", "name", "alt")
		run(nil, "ip", "link", "set", "alt", "netns", pid)
		run(nil, "ip", "addr", "add", address, "dev", extra)
		run(nil, "ip", "link", "set", extra, "up")
	}
	if enc.Encode(start) != nil || next() != "ready" {
		t.Fatal("endpoint failed")
	}
	return func(r request) string {
		t.Helper()
		if e := enc.Encode(r); e != nil {
			t.Fatal(e)
		}
		s := next()
		if (r.Op == "send" || r.Op == "send6") && s != "ok" {
			t.Fatal(s)
		}
		return s
	}
}

func TestNetworkModels(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Linux network namespaces")
	}
	for _, mode := range []string{"profile", "execution", "tracking", "tracking-tcp", "dnat42000", "dnat42001", "dnat-reply", "routing", "routing6", "forwarding", "wire"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "tracking-tcp" {
				modelCase(t, "tracking", trackingTCPDocs(t), "PASS")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			runIsolated(t, ctx, kernelCase{Mode: mode}, "Completed isolated network checks "+mode)
		})
	}
}

func TestSplitForwarding(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Linux network namespaces")
	}
	for _, target := range []string{"split0", "split1"} {
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			runIsolated(t, ctx, kernelCase{Mode: target}, "Completed isolated network checks "+target)
		})
	}
}

func testNetwork(t *testing.T, ctx context.Context, run command, mode string) {
	switch mode {
	case "profile":
		probeProfile(t, run)
		return
	case "tracking-tcp":
		probeTrackingTCP(t, ctx, run)
		return
	case "wire":
		probeWire(t, ctx, run)
		return
	}
	lan := startEndpoint(t, ctx, run, "lan0", "192.0.2", mode)
	wan := startEndpoint(t, ctx, run, "wan0", "198.51.100", mode)
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "execution":
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		probeHooks(t, run, lan, wan)
	case "forwarding":
		probeForwarding(t, run, lan, wan)
	case "split0", "split1":
		probeSplitPath(t, run, lan, wan, mode == "split1")
	case "tracking":
		probeTracking(t, run, lan, wan)
	case "dnat42000", "dnat42001":
		probeNAT(t, run, lan, wan, strings.TrimPrefix(mode, "dnat"))
	case "dnat-reply":
		probeNATReply(t, run, lan, wan)
	case "routing":
		probeRoutes(t, run)
	case "routing6":
		probeIPv6Routes(t, run)
	default:
		t.Fatal(mode)
	}
}
func counters(run command) map[string]int {
	result := map[string]int{}
	for _, item := range array(document(run(nil, "nft", "-nj", "list", "ruleset")).(object)["nftables"]) {
		r, ok := item.(object)["rule"].(object)
		if !ok {
			continue
		}
		for _, expr := range array(r["expr"]) {
			if c, ok := expr.(object)["counter"].(object); ok {
				label := opt(r, "comment", strconv.Itoa(len(result)))
				result[label] = integer(c["packets"], 0, 1<<30)
			}
		}
	}
	return result
}
func observe(t *testing.T, run command, what, src, want string, expected map[string]int) {
	t.Helper()
	got := counters(run)
	if src != want || !reflect.DeepEqual(got, expected) {
		t.Fatalf("%s peer=%q expected=%q counters=%v expected=%v", what, src, want, got, expected)
	}
	t.Logf("%s peer=%q", what, src)
}
func datagram(i, o int, src string, sport int, dst string, port int) flow {
	a, b := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	return flow{i: i, o: o, f: family(a), proto: "udp", point: coords{addrNumber(a), addrNumber(b), num(sport), num(port)}}
}

// These nft rules are independent of the Go models they exercise.
func probeProfile(t *testing.T, run command) {
	link := "lo"
	for i, name := range []string{"approved", "rejected"} {
		d := docsFor(t, "profile", "current", "profile-"+name, "profile-operator")
		v, sets := networkPolicies(d, false)
		chain := aclProgram(v, "input", array(document(d["candidate"])))
		run([]byte(fmt.Sprintf(`
table inet profile {
  chain gate {
    type filter hook input priority 0; policy drop;
    iifname "lan0" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp sport 43000 udp dport 42000 counter accept
    iifname "wan0" ip6 saddr ::1 ip6 daddr ::1 udp sport 43000 udp dport 42000 counter %s
    iifname "lan0" ip6 saddr ::1 ip6 daddr ::1 udp sport 43000 udp dport 42000 counter accept
    meta l4proto udp udp dport 42000 counter drop
  }
}
`, []string{"drop", "accept"}[i])), "nft", "-f", "-")
		for _, dev := range []string{"lan0", "wan0", "spare0"} {
			run(nil, "ip", "link", "set", link, "down")
			run(nil, "ip", "link", "set", link, "name", dev)
			run(nil, "ip", "link", "set", dev, "up")
			link = dev
			for _, addr := range []string{loopback, "::1"} {
				f := datagram(slices.Index(v.links, dev)+2, 0, addr, 43000, addr, 42000)
				r := sets[0].lookup(v, f)[1]
				winner := 3
				if r != nil {
					winner = r.index
				}
				action, trace := chain.evaluate(f)
				index := winner
				if r == nil {
					index = -1
				}
				if len(trace) != 1 || trace[0].index != index || (action == "accept") != (r != nil && r.allow) {
					t.Fatal("lowered chain differs from profile", name, dev, addr, trace, action)
				}
				expected := counters(run)
				if len(expected) != 4 {
					t.Fatal(expected)
				}
				expected[strconv.Itoa(winner)]++
				observe(t, run, name+" "+dev+" "+addr, localUDP(t, addr, 43000, addr, 42000), packetSource(addr, 43000, r != nil && r.allow), expected)
				for _, sport := range []int{42999, 43001} {
					adjacent := datagram(f.i, 0, addr, sport, addr, 42000)
					if sets[0].lookup(v, adjacent)[1] != nil {
						t.Fatal("out-of-range source port matched", sport)
					}
					expected["3"]++
					observe(t, run, format("%s %s %s %d", name, dev, addr, sport), localUDP(t, addr, sport, addr, 42000), "", expected)
				}
			}
		}
		run(nil, "nft", "delete", "table", "inet", "profile")
	}
}

func probeHooks(t *testing.T, run command, lan, wan endpoint) {
	run([]byte(`
table inet hooks {
 chain early {
   type filter hook forward priority -10; policy drop;
   meta l4proto udp counter accept comment "early.0"
 }
 chain before {
   type filter hook prerouting priority 0; policy accept;
   meta l4proto udp counter comment "before.policy"
 }
 chain after {
   type filter hook postrouting priority 0; policy accept;
   meta l4proto udp counter comment "after.policy"
 }
 chain local {
   type filter hook input priority 0; policy drop;
   icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
   iifname "lan0" ip saddr 192.0.2.0/24 ip daddr 192.0.2.1 udp dport 42000 counter accept comment "local.0"
   meta l4proto udp counter comment "local.policy"
 }
 chain send {
   type filter hook output priority 0; policy accept;
   meta l4proto udp counter return comment "send.0"
 }
}
table ip hooks {
 chain finish {
   counter return comment "finish.0"
 }
 chain inspect {
   counter goto finish comment "inspect.0"
   counter accept comment "inspect.1"
 }
 chain late {
   type filter hook forward priority 10; policy accept;
   meta l4proto udp counter jump inspect comment "late.0"
   iifname "lan0" oifname "wan0" ip saddr 192.0.2.0/24 ip daddr 198.51.100.0/24 udp dport 42001 counter drop comment "late.1"
   meta l4proto udp counter comment "late.policy"
 }
}
table ip6 hooks {
 chain only6 {
   type filter hook forward priority 10; policy drop;
   meta l4proto udp counter comment "only6.policy"
 }
}
`), "nft", "-f", "-")
	var observedHooks []hookProbe
	for _, h := range hookProbes() {
		p, packet := parseProgram(h.docs(t))
		verdict, trace := p.evaluate(packet)
		expected := counters(run)
		var steps []object
		for _, e := range trace {
			detail, _ := p.describe(e)
			steps = append(steps, detail)
			if e.chain == "send" && e.index < 0 {
				continue
			}
			key := "policy"
			if e.index >= 0 {
				key = strconv.Itoa(e.index)
			}
			expected[e.chain+"."+key]++
		}
		checkHookTrace(t, h, verdict, steps)
		var observed string
		send, read := "send", "read"
		if h.family == 6 {
			send, read = "send6", "read6"
		}
		switch h.path {
		case "input":
			c := udpSocket(t, h.dst, h.port)
			lan(request{send, 43000, h.dst, h.port})
			observed = receiveUDP(t, c)
			c.Close()
		case "output":
			c := udpSocket(t, h.src, 43000)
			sendUDP(t, c, h.dst, h.port)
			c.Close()
			observed = wan(request{Op: read, Port: h.port})
		case "forward":
			lan(request{send, 43000, h.dst, h.port})
			observed = wan(request{Op: read, Port: h.port})
		}
		observe(t, run, format("IPv%d %s %d %s", h.family, h.path, h.port, verdict), observed, packetSource(h.src, 43000, verdict == "accept"), expected)
		observedHooks = append(observedHooks, h)
	}
	if !completeHooks(observedHooks) {
		t.Fatal("incomplete live hook matrix", observedHooks)
	}
}

func probeTracking(t *testing.T, run command, lan, wan endpoint) {
	const orig = `iifname "lan0" oifname "wan0" ip saddr 192.0.2.2 ip daddr 198.51.100.2 udp sport 42000-42001 udp dport 42000-42001`
	const reply = `iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr 192.0.2.2 udp sport 42000-42001 udp dport 42000-42001`
	seen := map[string]bool{}
	var history []string
	for _, name := range []string{"current", "approved", "rejected", "approved"} {
		var hits []string
		v, views := networkPolicies(docsFor(t, "tracking", "tracking-current", "tracking-"+name, "tracking-operator"), true)
		batch := ""
		if name != "current" {
			batch = "delete table ip tracked\n"
		}
		batch += `table ip tracked {
 chain gate {
 type filter hook forward priority filter; policy drop;
`
		if name == "current" {
			batch += "ct state new ct direction original " + orig + " counter accept comment \"new.allow\"\n"
		}
		batch += "ct state established ct direction original " + orig + " counter accept comment \"established_original.allow\"\n"
		if name != "rejected" {
			batch += "ct state established ct direction reply " + reply + " counter accept comment \"established_reply.allow\"\n"
		}
		batch += `ct state new counter drop comment "new.deny"
 ct state established ct direction reply counter drop comment "established_reply.deny"
 ct state established ct direction original counter drop comment "established_original.deny"
 ct state related ct direction reply ip protocol icmp icmp type destination-unreachable counter drop comment "related_reply.deny"
 }
}
`
		run([]byte(batch), "nft", "-f", "-")
		probe := func(view string, reverse bool, port int) {
			if view == "established_reply" && !reverse || view == "established_original" && reverse {
				t.Fatal("wrong established direction", name, view, reverse)
			}
			tx, rx, i, o, src, dst := lan, wan, v.id("name:lan0"), v.id("name:wan0"), lanIP, wanIP
			if reverse {
				tx, rx, i, o, src, dst = rx, tx, o, i, dst, src
			}
			r := views[slices.Index(trackingViews, view)].lookup(v, datagram(i, o, src, port, dst, port))[1]
			allow := r != nil && r.allow
			suffix := ".deny"
			if allow {
				suffix = ".allow"
			}
			expected := counters(run)
			expected[view+suffix]++
			tx(request{"send", port, dst, port})
			observe(t, run, name+" "+view+suffix, rx(request{Op: "read", Port: port}), packetSource(src, port, allow), expected)
			seen[view] = true
			hits = append(hits, view+suffix)
		}
		if name == "current" {
			probe("new", true, 42001)
			// An otherwise permitted UDP datagram reaches a closed port.
			// The real kernel then supplies the associated ICMP reply.
			outbound := datagram(v.id("name:lan0"), v.id("name:wan0"), lanIP, 42000, wanIP, 42001)
			back := datagram(outbound.o, outbound.i, wanIP, 0, lanIP, 0)
			back.proto = "icmp"
			start := views[slices.Index(trackingViews, "new")].lookup(v, outbound)[1]
			reply := views[slices.Index(trackingViews, "related_reply")].lookup(v, back)[1]
			if start == nil || !start.allow || (reply != nil && reply.allow) {
				t.Fatal("related reply fixture")
			}
			want := counters(run)
			want["new.allow"]++
			want["related_reply.deny"]++
			wan(request{Op: "close", Port: 42001})
			lan(request{"send", 42000, wanIP, 42001})
			deadline := time.Now().Add(2 * time.Second)
			for !reflect.DeepEqual(counters(run), want) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			observe(t, run, "related_reply.deny", "", "", want)
			seen["related_reply"] = true
			hits = append(hits, "new.allow", "related_reply.deny")
			wan(request{Op: "reopen", Port: 42001})
			probe("new", false, 42000)
			probe("established_reply", true, 42000)
		} else {
			probe("new", false, 42001)
		}
		probe("established_original", false, 42000)
		probe("established_reply", true, 42000)
		history = append(history, name+" "+strings.Join(hits, " "))
	}
	want := []string{
		"current new.deny new.allow related_reply.deny new.allow established_reply.allow established_original.allow established_reply.allow",
		"approved new.deny established_original.allow established_reply.allow",
		"rejected new.deny established_original.allow established_reply.deny",
		"approved new.deny established_original.allow established_reply.allow",
	}
	if !slices.Equal(history, want) || len(seen) != 4 {
		t.Fatal("tracking history", history)
	}
	for _, tc := range trackingMatrix {
		if seen[tc.view] != tc.live {
			t.Fatal("unexpected kernel coverage", tc.view, seen[tc.view])
		}
	}
}

func probeNAT(t *testing.T, run command, lan, wan endpoint, port string) {
	d := natDocs(t, "approved")
	v, sets := networkPolicies(d, false)
	local := udpSocket(t, "192.0.2.1", 42000)
	defer local.Close()
	run([]byte(strings.ReplaceAll(`
table ip bindings {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42000 udp dport 42001 counter dnat to 198.51.100.2:PORT comment "dnat"
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42001 udp dport 42001 counter redirect to :42000 comment "redirect"
 }
 chain post {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "wan0" ip daddr 198.51.100.2 udp sport 42001 udp dport 42000 counter snat to 198.51.100.1:42000 comment "snat"
  oifname "wan0" ip daddr 198.51.100.2 udp sport 42000 udp dport 42001 ct status != dnat counter masquerade to :42000 comment "masquerade"
 }
 chain isolate {
  type filter hook forward priority filter; policy accept;
  ct status dnat ip saddr 192.0.2.2 ip daddr 198.51.100.2 udp dport 42001 counter drop comment "blocked"
 }
}
`, "PORT", port)), "nft", "-f", "-")
	tested := 0
	var retainedPeer string
	for _, c := range mappings(v, d["bindings"]) {
		if c.kind == "dnat" && c.port.String() != port || c.kind != "dnat" && port != "42000" {
			continue
		}
		tested++
		m := c.translated
		r := sets[0].lookup(v, m)[1]
		allow := r != nil && r.allow
		expected := counters(run)
		expected[c.kind]++
		if !allow {
			expected["blocked"]++
		}
		sport := int(c.original.point[2].Int64())
		src, s := asAddr(4, m.point[0]).String(), int(m.point[2].Int64())
		dst := int(m.point[3].Int64())
		back := c.restored
		reply := sets[0].lookup(v, back)[1]
		peer := packetSource(asAddr(4, back.point[0]).String(), int(back.point[2].Int64()), reply != nil && reply.allow)
		if c.kind == "dnat" && allow {
			retainedPeer = peer
		}
		for range 2 {
			lan(request{"send", sport, asAddr(4, c.original.point[1]).String(), int(c.original.point[3].Int64())})
			var got string
			if m.o == 0 {
				got = receiveUDP(t, local)
			} else {
				got = wan(request{Op: "read", Port: dst})
			}
			observe(t, run, c.kind, got, packetSource(src, s, allow), expected)
			if !allow {
				break
			}
			if m.o == 0 {
				sendUDP(t, local, src, s)
			} else {
				wan(request{"send", dst, src, s})
			}
			observe(t, run, c.kind+" reply", lan(request{Op: "read", Port: sport}), peer, expected)
		}
	}
	if (port == "42000" && tested != 4) || (port == "42001" && tested != 1) {
		t.Fatal("missing mappings", tested)
	}
	if port == "42000" {
		if retainedPeer != "192.0.2.1:42001" {
			t.Fatal("expected a permitted restored reply", retainedPeer)
		}
		// Remove the translation rules, keeping the hooks and the filter.
		// The confirmed tuple must still travel through its old binding.
		run(nil, "nft", "flush", "chain", "ip", "bindings", "pre")
		run(nil, "nft", "flush", "chain", "ip", "bindings", "post")
		expected := counters(run)
		lan(request{"send", 42000, "192.0.2.1", 42001})
		observe(t, run, "retained DNAT", wan(request{Op: "read", Port: 42000}), packetSource(lanIP, 42000, true), expected)
		wan(request{"send", 42000, lanIP, 42000})
		observe(t, run, "retained reply", lan(request{Op: "read", Port: 42000}), retainedPeer, expected)
	}
}

func probeNATReply(t *testing.T, run command, lan, wan endpoint) {
	d := natReplyDocs(t)
	v, sets := networkPolicies(d, false)
	c := mappings(v, d["bindings"])[0]
	out, back := c.translated, c.restored
	forward, reply := sets[0].lookup(v, out)[1], sets[0].lookup(v, back)[1]
	if forward == nil || !forward.allow || reply == nil || reply.allow ||
		back.i != v.id("name:wan0") || back.o != v.id("name:lan0") ||
		asAddr(4, back.point[0]).String() != "192.0.2.1" || back.point[2].Uint64() != 42001 ||
		asAddr(4, back.point[1]).String() != lanIP || back.point[3].Uint64() != 42000 {
		t.Fatal("expected a reply-only denial", describe(back.point))
	}
	// Check both interfaces before inverse DNAT. At priority 110 the
	// router has restored the gateway address and source port.
	run([]byte(`
table ip replytest {
 chain pre {
  type nat hook prerouting priority dstnat; policy accept;
  iifname "lan0" ip daddr 192.0.2.1 udp sport 42000 udp dport 42001 counter dnat to 198.51.100.2:42000 comment "dnat"
 }
 chain gate {
  type filter hook forward priority filter; policy drop;
  ct direction original iifname "lan0" oifname "wan0" ip saddr 192.0.2.2 ip daddr 198.51.100.2 udp sport 42000 udp dport 42000 counter accept comment "out"
  ct direction reply iifname "wan0" oifname "lan0" ip saddr 198.51.100.2 ip daddr 192.0.2.2 udp sport 42000 udp dport 42000 counter accept comment "back"
 }
 chain post {
  type nat hook postrouting priority srcnat; policy accept;
 }
 chain restorecheck {
  type filter hook postrouting priority 110; policy accept;
  oifname "lan0" ip saddr 192.0.2.1 ip daddr 192.0.2.2 udp sport 42001 udp dport 42000 counter drop comment "restored"
 }
}
`), "nft", "-f", "-")
	expected := counters(run)
	expected["dnat"]++
	expected["out"]++
	lan(request{"send", 42000, "192.0.2.1", 42001})
	observe(t, run, "DNAT forward", wan(request{Op: "read", Port: 42000}), packetSource(asAddr(4, out.point[0]).String(), int(out.point[2].Int64()), forward.allow), expected)
	expected["back"]++
	expected["restored"]++
	wan(request{"send", 42000, lanIP, 42000})
	observe(t, run, "restored drop", lan(request{Op: "read", Port: 42000}), packetSource(asAddr(4, back.point[0]).String(), int(back.point[2].Int64()), reply.allow), expected)
}

func probeRoutes(t *testing.T, run command) {
	local := routeDocs(t, "primary")
	query := document(local["query"]).(object)
	query["packet"].(object)["dst"] = "192.0.2.1"
	local["query"] = encodeTest(t, query)
	selected := routeProposal(local).report["paths"].([]object)
	gotLocal := array(document(run(nil, "ip", "-j", "route", "get", "192.0.2.1", "from", lanIP, "iif", "lan0")))
	if len(selected) != 1 || selected[0]["kind"] != "local" || len(gotLocal) != 1 || gotLocal[0].(object)["type"] != "local" {
		t.Fatal("local route mismatch", selected, gotLocal)
	}
	run(nil, "ip", "route", "add", "default", "via", wanIP, "metric", "1")
	for i, name := range []string{"tun0", "tun1"} {
		run(nil, "ip", "link", "add", name, "type", "ipip", "local", "198.51.100.1", "remote", format("198.51.100.%d", i+2))
		run(nil, "ip", "link", "set", name, "up")
		run(nil, "ip", "route", "add", "203.0.113.0/24", "dev", name, "metric", strconv.Itoa(10*(i+1)))
	}
	for i, name := range []string{"primary", "backup", "fallback"} {
		if i > 0 {
			run(nil, "ip", "link", "delete", format("tun%d", i-1))
		}
		r := routeProposal(routeDocs(t, name)).report
		dev := strings.TrimPrefix(str(r["paths"].([]object)[0]["oif"]), "name:")
		ingress := strings.TrimPrefix(str(r["ingress"]), "name:")
		got := array(document(run(nil, "ip", "-j", "route", "get", "203.0.113.20", "from", lanIP, "iif", ingress)))
		_, isolated := r["violations"].(object)["isolation_violation"]
		if len(got) != 1 || got[0].(object)["dev"] != dev || isolated != (dev == "wan0") {
			t.Fatal(name, r, got)
		}
		t.Log(name, dev)
	}
}

func probeIPv6Routes(t *testing.T, run command) {
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/all/forwarding", []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// A veth represents the tunnel egress for route lookup only. We do
	// not test tunnel transport or endpoint delivery with these queries.
	run(nil, "ip", "link", "add", "tun1", "type", "veth", "peer", "name", "peer6")
	run(nil, "ip", "link", "set", "peer6", "up")
	run(nil, "ip", "link", "set", "tun1", "up")
	run(nil, "ip", "-6", "addr", "add", lan6+"1/64", "dev", "lan0", "nodad")
	run(nil, "ip", "-6", "addr", "add", "2001:db8:3::1/64", "dev", "wan0", "nodad")
	run(nil, "ip", "-6", "addr", "add", "2001:db8:4::1/64", "dev", "tun1", "nodad")
	run(nil, "ip", "-6", "route", "add", "default", "dev", "wan0", "metric", "1")
	run(nil, "ip", "-6", "route", "add", wan6+"/64", "dev", "tun1", "metric", "5")
	for _, name := range []string{"primary", "fallback"} {
		if name == "fallback" {
			run(nil, "ip", "link", "delete", "tun1")
		}
		r := routeProposal(ipv6RouteDocs(t, name)).report
		dev := strings.TrimPrefix(str(r["paths"].([]object)[0]["oif"]), "name:")
		got := array(document(run(nil, "ip", "-6", "-j", "route", "get", wan6+"20", "from", lan6+"2", "iif", "lan0")))
		if len(got) != 1 || got[0].(object)["dev"] != dev || (r["status"] == "FAIL") != (dev == "wan0") {
			t.Fatal(name, r, got)
		}
		t.Log("IPv6 lookup", name, dev)
	}
}

func probeWire(t *testing.T, ctx context.Context, run command) {
	run(nil, "ip", "link", "set", "lo", "up")
	const host = "127.0.0.1/32"
	const all = "0.0.0.0/0"
	one := func(addr string, port int) object {
		r := fixtureRule("udp", addr, host, port)
		r["sport"] = []int{44000, 44000}
		return r
	}
	deny := fixtureRule("udp", all, all, 42001)
	deny["action"] = "deny"
	deny["dport"] = []int{42001, 42002}
	rows := encodeTest(t, []object{one(host, 42001), deny})
	tx, err := expectedBatch(rows)
	if err != nil {
		t.Fatal(err)
	}
	run(tx, "nft", "-j", "-f", "-")
	err = exec.CommandContext(ctx, "../bazel-bin/wire/wire_probe").Run()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 70 {
		t.Fatal("Rattle wire probe", err)
	}
	for i, port := range []int{42001, 42002, 42003, 42001} {
		src := loopback
		if i == 3 {
			src = "127.0.0.2"
		}
		rules := []object{one(src+"/32", port)}
		guard := encodeTest(t, object{"management": rules, "forbidden": rules, "exceptions": []object{}})
		p, e := parsePolicies(sample("[]", string(rows), string(guard)), false)
		if e != nil {
			t.Fatal(e)
		}
		d, e := compare(ctx, p, DefaultBudget)
		if e != nil {
			t.Fatal(e)
		}
		w, ok := d.Violations["missing_management"]
		alt, found := d.Violations["isolation_violation"]
		if ok == found {
			t.Fatal(d)
		}
		if !ok {
			w = alt
		}
		verdict := (status.ExitCode() >> (2 * i)) & 3
		code := 0
		if w.Candidate.Action == "permit" {
			code = 2
		} else if w.Candidate.Index != nil {
			code = 1
		}
		if code != verdict || w.Src != src || int(w.Dport) != port {
			t.Fatal(w, verdict)
		}
		expected := counters(run)
		if len(expected) != 4 {
			t.Fatal(expected)
		}
		expected[strconv.Itoa(3-verdict)]++
		observe(t, run, format("wire %s %d verdict=%d", src, port, verdict), localUDP(t, src, 44000, loopback, port), packetSource(src, 44000, verdict == 2), expected)
	}
}
