package netx

import (
	"net/netip"
	"testing"
	"time"
)

func TestPingerLoopback(t *testing.T) {
	for _, c := range []struct {
		family string
		dst    netip.Addr
	}{{"ipv4", netip.MustParseAddr("127.0.0.1")}, {"ipv6", netip.IPv6Loopback()}} {
		p, err := NewPinger(c.family)
		if err != nil {
			t.Fatalf("%s: %v", c.family, err)
		}
		// The clock steps by about a millisecond, so a loopback echo can read 0.
		rtt, ok := p.Echo(c.dst, 56, 900*time.Millisecond)
		if !ok || rtt < 0 || rtt > 900*time.Millisecond {
			t.Errorf("%s: echo to %v = %v, %v; want a reply", c.family, c.dst, rtt, ok)
		}
	}
	p, err := NewPinger("ipv4")
	if err != nil {
		t.Fatal(err)
	}
	// 192.0.2.1 (RFC 5737) should not answer; the wait bounds the call.
	start := time.Now()
	if _, ok := p.Echo(netip.MustParseAddr("192.0.2.1"), 56, 300*time.Millisecond); ok {
		t.Error("an echo to a documentation address was answered")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("an unanswered echo took %v with a 300 ms wait", d)
	}
}
