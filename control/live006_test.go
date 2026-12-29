// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"
)

// .3 hits the first of two identical denies before an overlapping permit,
// .2 matches the permit and .4 falls through. Responses have distinct rules.
func eventPolicy(t *testing.T) []byte {
	var rules []object
	for _, proto := range []string{"tcp", "icmp"} {
		deny := fixtureRule(proto, "127.0.0.3/32", loopback+"/32", 42004)
		deny["action"] = "deny"
		permit := fixtureRule(proto, "127.0.0.2/31", loopback+"/32", 42004)
		reply := fixtureRule(proto, loopback+"/32", probeSource+"/32", 42004)
		reply["sport"], reply["dport"] = reply["dport"], reply["sport"]
		if proto == "icmp" {
			for _, r := range []object{deny, permit, reply} {
				delete(r, "sport")
				delete(r, "dport")
			}
		}
		rules = append(rules, deny, deny, permit, reply)
	}
	return encodeTest(t, rules)
}

// Both approval modes use the same isolated transaction, rejection control,
// fresh numeric readback and canonical rollback.
func checkLiveEvents(t *testing.T, ctx context.Context, mode string, live LiveFiles, write func(string, []byte), listing func() liveReading, enc *json.Encoder) {
	old, next := []byte("[]"), eventPolicy(t)
	write(live.Current, old)
	write(live.Candidate, next)
	authorized := encodeTest(t, object{
		"exceptions": json.RawMessage(next), "management": []object{}, "forbidden": []object{},
	})
	write(live.Operator, authorized)
	before := listing()
	bad := bytes.Replace(before.Listing, []byte(`"input"`), []byte(`"forward"`), 1)
	if bytes.Equal(bad, before.Listing) {
		t.Fatal("missing input hook")
	}
	write(live.Running, bad)
	var exact LiveApproval
	var counters CounterApproval
	verify := func() error {
		var err error
		if mode == "exact" {
			exact, err = VerifyLive(ctx, "..", live, DefaultBudget)
		} else {
			counters, err = VerifyLiveCounters(ctx, "..", live, before.Namespace, DefaultBudget)
		}
		return err
	}
	var rejection *Rejection
	var unsupported struct{ Status, Reason string }
	if err := verify(); !errors.As(err, &rejection) || rejection.Code != 2 ||
		json.Unmarshal(rejection.Report, &unsupported) != nil || unsupported.Status != "UNKNOWN" ||
		unsupported.Reason != "unsupported kernel listing" || exact.Report() != nil || counters.Report() != nil {
		t.Fatal("expected a specific rejection of the forward hook", err)
	}
	write(live.Running, before.Listing)
	var namespace uint64
	if mode == "counters" {
		namespace = before.Namespace
	}
	write(live.Operator, []byte(`{"exceptions":[],"management":[],"forbidden":[]}`))
	if err := verify(); !errors.As(err, &rejection) || rejection.Code != 1 ||
		exact.Report() != nil || counters.Report() != nil {
		t.Fatal("expected denied change without a grant", err)
	}
	checkLiveReplay(t, ctx, live, namespace, rejection.Report, "FAIL")
	write(live.Operator, authorized)
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	report := exact.Report()
	if mode == "counters" {
		report = counters.Report()
	}
	saved := checkLiveReplay(t, ctx, live, namespace, report, "PASS")
	if err := enc.Encode("refresh"); err != nil {
		t.Fatal(err)
	}
	fresh := listing()
	if fresh.Namespace != before.Namespace || bytes.Equal(before.Listing, fresh.Listing) != (mode == "exact") {
		t.Fatal("wrong refresh")
	}
	write(live.Running, fresh.Listing)
	if mode == "counters" {
		if status, err := RecheckLive(ctx, "..", live, namespace, saved, DefaultBudget); err == nil || status != "" {
			t.Fatal("audit accepted a refreshed counter snapshot", status, err)
		}
	}
	var tx []byte
	var err error
	if mode == "exact" {
		tx, err = exact.Consume(ctx, live, exact.Report())
	} else {
		var audit CounterAudit
		tx, audit, err = counters.Consume(ctx, live, fresh.Namespace, counters.Report())
		if audit != (CounterAudit{digest(before.Listing), digest(fresh.Listing)}) {
			t.Fatal("wrong counter audit", audit, err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if mode == "exact" {
		if again, e := exact.Consume(ctx, live, report); e == nil || again != nil {
			t.Fatal("exact grant used twice")
		}
	} else if again, _, e := counters.Consume(ctx, live, fresh.Namespace, report); e == nil || again != nil {
		t.Fatal("counter grant used twice")
	}
	rollback, err := expectedBatch(old)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := NewReadbackFence(fresh.Namespace, live.Generation, fresh.Listing, tx)
	if err != nil {
		t.Fatal(err)
	}
	check := func(b liveReading, side string) {
		got, e := fence.CheckRecovery(b.Namespace, live.Generation, fresh.Listing, tx, rollback, b.Listing)
		if e != nil || got != side {
			t.Fatal("installed revision", got, side, e)
		}
	}
	check(fresh, "previous")
	if err := enc.Encode(tx); err != nil {
		t.Fatal(err)
	}
	installed := listing()
	check(installed, "candidate")
	if err := CheckReadback(tx, installed.Listing); err != nil {
		t.Fatal(err)
	}
	if err := enc.Encode(rollback); err != nil {
		t.Fatal(err)
	}
	restored := listing()
	check(restored, "previous")
	if err := CheckReadback(rollback, restored.Listing); err != nil {
		t.Fatal(err)
	}
	t.Log("verified TCP and ICMP first-match, fallback, response events and rollback", mode)
}

// This entry point runs only inside the already isolated TestKernelChild.
func serveLiveEvents(t *testing.T, mode string, run command, read func() []byte, send func([]byte), dec *json.Decoder) {
	old, next := []byte("[]"), eventPolicy(t)
	p, err := parsePolicies(snapshot{current: old, candidate: next}, true)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := expectedBatch(old)
	if err != nil {
		t.Fatal(err)
	}
	install := func(tx []byte) {
		run(tx, "nft", "-j", "-f", "-")
		if err := CheckReadback(tx, read()); err != nil {
			t.Fatal(err)
		}
	}
	run(nil, "ip", "link", "set", "lo", "up")
	install(initial)
	before := read()
	send(before)
	var request string
	if dec.Decode(&request) != nil || request != "refresh" || !bytes.Equal(before, read()) {
		t.Fatal("expected undisturbed baseline")
	}
	if mode == "counters" {
		if localUDP(t, probeSource, 44000, loopback, 42001) != "" {
			t.Fatal("unexpected delivery on empty ACL")
		}
	} else if mode != "exact" {
		t.Fatal("unknown event mode")
	}
	fresh := read()
	send(fresh)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(loopback), Port: 42004})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	probe := func(side int, tx []byte, proto string, src, sport, requestEvent, replyEvent int) {
		t.Helper()
		at := point{0x7f000000 + uint64(src), 0x7f000001, uint64(sport), 42004}
		if proto == "icmp" {
			at[2], at[3] = 0, 0
		}
		r := p.classify(proto, at)[side]
		event := func(r *rule) int {
			if r == nil {
				return 0
			}
			return r.index + 1
		}
		if event(r) != requestEvent || allows(r) != (replyEvent != 0) {
			t.Fatal("unexpected reference decision", proto, at, event(r))
		}
		if allows(r) {
			reverse := point{at[1], at[0], at[3], at[2]}
			response := p.classify(proto, reverse)[side]
			if !allows(response) || event(response) != replyEvent {
				t.Fatal("unexpected return rule", proto, reverse)
			}
		}
		before := read()
		source := address(at[0])
		var ok bool
		if proto == "tcp" {
			ok = trafficTCP(t, ctx, tcp, source, sport)
		} else {
			ok = trafficICMP(t, ctx, source)
		}
		if ok != allows(r) {
			t.Fatal("wrong delivery", proto, source, ok)
		}
		compareEvents(t, tx, before, read(), len(p[side]), proto, requestEvent, replyEvent)
	}
	expected, err := expectedBatch(next)
	if err != nil {
		t.Fatal(err)
	}
	var tx []byte
	if dec.Decode(&tx) != nil || !bytes.Equal(tx, expected) || !bytes.Equal(fresh, read()) {
		t.Fatal("unexpected transaction or drift")
	}
	install(tx)
	// The last probe may leave final TCP teardown packets in flight.
	probe(1, tx, "icmp", 3, 0, 5, 0)
	probe(1, tx, "icmp", 4, 0, 0, 0)
	probe(1, tx, "icmp", 2, 0, 7, 8)
	probe(1, tx, "tcp", 3, 44000, 1, 0)
	probe(1, tx, "tcp", 4, 44000, 0, 0)
	probe(1, tx, "tcp", 2, 44000, 3, 4)
	send(read())
	var rollback []byte
	if dec.Decode(&rollback) != nil || !bytes.Equal(rollback, initial) || CheckReadback(tx, read()) != nil {
		t.Fatal("unexpected rollback or drift")
	}
	install(rollback)
	probe(0, rollback, "icmp", 2, 0, 0, 0)
	probe(0, rollback, "tcp", 2, 44001, 0, 0)
	send(read())
}

func compareEvents(t *testing.T, tx, before, after []byte, n int, proto string, request, reply int) {
	t.Helper()
	snapshot := func(data []byte) *counterSnapshot {
		if err := CheckReadback(tx, data); err != nil {
			t.Fatal(err)
		}
		c, err := maskCounters(data, n)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := snapshot(before), snapshot(after)
	if !a.accepts(b) {
		t.Fatal("changed handles or regressing counters")
	}
	// Slot zero belongs to the fragment guard. The final slot records
	// event zero. TCP retransmissions and teardown can add multiple packets.
	for slot := 0; slot <= n+1; slot++ {
		label := slot
		if slot == n+1 {
			label = 0
		}
		want := slot > 0 && (label == request || reply != 0 && label == reply)
		for _, i := range []int{2 * slot, 2*slot + 1} {
			if (b.totals[i] > a.totals[i]) != want {
				t.Fatal("wrong counter delta", proto, slot, label, a.totals, b.totals)
			}
		}
		if want && proto == "icmp" {
			count := func(data []byte) uint64 { return packetCount(t, func() []byte { return data }, slot-1) }
			if count(after) != count(before)+1 {
				t.Fatal("one echo packet per matching direction expected", label)
			}
		}
	}
}
