package ports

import (
	"slices"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

func messageKeys(c result.Check) []string {
	var k []string
	for _, group := range [][]result.Message{c.Inferences, c.NotProven, c.Warnings} {
		for _, m := range group {
			k = append(k, m.Key)
		}
	}
	if c.Error != nil {
		k = append(k, c.Error.Key)
	}
	return k
}

// syntheticScan is a scan of ports 1–200 in which the given ports ended so; the
// rest are open.
func syntheticScan(ends map[uint16]class) scanResult {
	r := scanResult{best: new([65536]class), tested: portsFrom(1, 200), passes: 2, controlSent: 400, controlLost: 2, rate: 400, states: 4000}
	r.tries = new([65536]uint8)
	for _, p := range r.tested {
		r.best[p] = open
		r.attempted.add(p)
		r.tries[p] = 1
	}
	for p, c := range ends {
		r.best[p] = c
	}
	for range 400 {
		r.controlRTT = append(r.controlRTT, 30*time.Millisecond)
	}
	return r
}

// Rows follow the "Status rules" tables of docs/methods/tcp-ports.md and
// udp-ports.md, in order; rules 0a to 0c are decided before scanning and are
// covered by TestRun.
func TestStatusRules(t *testing.T) {
	aborted := syntheticScan(nil)
	aborted.aborted, aborted.pauses = true, 5
	nothing := syntheticScan(nil)
	for _, p := range nothing.tested {
		nothing.best[p] = untried
	}
	for _, tt := range []struct {
		name        string
		r           scanResult
		interrupted bool
		status      result.Status
		key         string
	}{
		{"1 the guard gave up", aborted, false, result.Invalid, "ports.warning.aborted"},
		{"1 interrupted before any port was tested", nothing, true, result.Invalid, "ports.warning.interrupted"},
		{"2 a port not reached", syntheticScan(map[uint16]class{25: noAnswer}), false, result.Warn, "tcp_ports.inference.no_answer"},
		{"2 a port answered by another", syntheticScan(map[uint16]class{80: intercepted}), false, result.Warn, "tcp_ports.inference.intercepted"},
		{"2 interrupted with a port not reached", syntheticScan(map[uint16]class{150: refused}), true, result.Warn, "ports.warning.interrupted"},
		{"3 every port open", syntheticScan(nil), false, result.Pass, ""},
		{"3 open as far as it went", syntheticScan(map[uint16]class{199: untried, 200: untried}), true, result.Pass, "ports.not_proven.untested"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newCheck(TCPID, Config{rate: 400, states: 4000}, "192.0.2.10:7443", "test")
			finish(&c, tt.r, nil, nil, true, tt.interrupted)
			if c.Status != tt.status || (tt.key != "" && !slices.Contains(messageKeys(c), tt.key)) {
				t.Fatalf("status %s messages %v; want %s with %s", c.Status, messageKeys(c), tt.status, tt.key)
			}
		})
	}
}

// The node's record splits UDP ports with no answer: probe lost on the way,
// reply lost on the way back, or probe from another address left unanswered.
func TestUDPNoAnswerSplitsByTheRecord(t *testing.T) {
	r := syntheticScan(map[uint16]class{53: noAnswer, 123: noAnswer, 1900: noAnswer})
	r.tested = append(r.tested, 1900)
	seen := make([]byte, 16384)
	seen[123/8] |= 0x80 >> (123 % 8)
	seen[8192+53/8] |= 0x80 >> (53 % 8)
	o := sortOut(r, seen)
	if !slices.Equal(o.lostReturn, []uint16{123}) || !slices.Equal(o.otherSource, []uint16{53}) || !slices.Equal(o.lostOutbound, []uint16{1900}) || len(o.noAnswer) != 0 {
		t.Fatalf("return %v other %v outbound %v plain %v", o.lostReturn, o.otherSource, o.lostOutbound, o.noAnswer)
	}
	if o := sortOut(r, nil); len(o.noAnswer) != 3 || o.udpSplit {
		t.Fatalf("without the record: %v", o.noAnswer)
	}
}

// The loss rate comes from the scan's own attempts on ports that answered: with
// none of 65531 lost, the Wilson bound is about 0.006%, and two passes leave
// well under one port that may only have lost both its probes.
func TestFalseBound(t *testing.T) {
	r := syntheticScan(nil)
	r.tested = portsFrom(1, 65531)
	for _, p := range r.tested {
		r.best[p], r.tries[p] = open, 1
	}
	if fb := falseBound(r, 65531); fb > 0.01 {
		t.Fatalf("false bound %v", fb)
	}
	for p := range uint16(6553) { // a tenth lost once
		r.tries[p+1] = 2
	}
	if fb := falseBound(r, 65531); fb < 500 || fb > 900 {
		t.Fatalf("false bound with 10%% loss %v", fb)
	}
	r.passes = 5
	if fb := falseBound(r, 65531); fb > 1 {
		t.Fatalf("false bound with 10%% loss after five passes %v", fb)
	}
}

func TestParsePorts(t *testing.T) {
	s, err := parsePorts("1-3, 3074,65535")
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[uint16]bool{0: false, 1: true, 3: true, 4: false, 3074: true, 65535: true} {
		if s.has(p) != want {
			t.Errorf("port %d: %v", p, !want)
		}
	}
	for _, bad := range []string{"0", "65536", "5-4", "http", "1-"} {
		if _, err := parsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := ranges([]uint16{1, 2, 3, 7, 9, 10}); !slices.Equal(got, [][2]int{{1, 3}, {7, 7}, {9, 10}}) {
		t.Fatalf("ranges %v", got)
	}
}
