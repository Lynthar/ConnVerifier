package ports

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fromPort is a connection that left from a given local port.
type fromPort struct {
	net.Conn
	local netip.AddrPort
}

func (c fromPort) LocalAddr() net.Addr { return net.TCPAddrFromAddrPort(c.local) }

// slowDialer connects after a handshake's delay, giving a dial from port zero the
// next free port as a system would, and counts those dials.
type slowDialer struct {
	next     atomic.Uint32
	fromZero atomic.Int64
	fail     atomic.Bool
	mu       sync.Mutex
	used     map[uint16]int
}

func (d *slowDialer) dial(_ context.Context, local netip.AddrPort, _ string, _ time.Duration) (net.Conn, error) {
	if local.Port() == 0 {
		d.fromZero.Add(1)
		local = netip.AddrPortFrom(local.Addr(), uint16(50000+d.next.Add(1)))
	}
	time.Sleep(20 * time.Millisecond)
	if d.fail.Load() {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	d.mu.Lock()
	d.used[local.Port()]++
	d.mu.Unlock()
	c, s := net.Pipe()
	go func() { s.Read(make([]byte, 64)); s.Close() }()
	return fromPort{c, local}, nil
}

// However many connections start before a slot's first one returns, the system
// picks one port a slot: every other connection leaves from a port already known.
func TestPoolTakesOnePortPerSlot(t *testing.T) {
	const slots = 8
	d := &slowDialer{used: map[uint16]int{}}
	p := &tcpProber{node: nodeIP, pool: newPool(clientIP, slots), dial: d.dial, dialWait: time.Second, replyWait: time.Second}
	p.try(context.Background(), 7445, 0) // the warm-up: one slot has its port before the scan
	var wg sync.WaitGroup
	for i := range 400 {
		wg.Go(func() { p.try(context.Background(), uint16(1+i), i%slots) })
	}
	wg.Wait()
	if n := d.fromZero.Load(); n != slots {
		t.Errorf("%d connections left from a port the system picked, want one a slot: %d", n, slots)
	}
	if len(d.used) != slots {
		t.Errorf("%d local ports used, want %d", len(d.used), slots)
	}
}

// A slot whose first connection failed has no port; the next one on it finds it.
func TestPoolFindsThePortAfterAFailedConnection(t *testing.T) {
	d := &slowDialer{used: map[uint16]int{}}
	d.fail.Store(true)
	p := &tcpProber{node: nodeIP, pool: newPool(clientIP, 2), dial: d.dial, dialWait: time.Second, replyWait: time.Second}
	if a := p.try(context.Background(), 25, 0); a.class != noAnswer {
		t.Fatalf("a dial that timed out: %+v", a)
	}
	d.fail.Store(false)
	for range 3 {
		p.try(context.Background(), 80, 0)
	}
	if n := d.fromZero.Load(); n != 2 || len(d.used) != 1 {
		t.Errorf("%d connections from a port the system picked, %d ports used; want 2 and 1", n, len(d.used))
	}
}

func TestDialWait(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name      string
		roundTrip time.Duration
		resends   int
		gap       time.Duration
		want      time.Duration
	}{
		{"a reset fails the connect at once", 250 * ms, 0, 0, 3000 * ms},
		{"so does it on a long path", 2900 * ms, 0, 0, 3000 * ms},
		{"four resends on a local network end inside the base wait", 1 * ms, 4, 500 * ms, 3000 * ms},
		{"at 110 ms they end at 2.55 s", 110 * ms, 4, 500 * ms, 3050 * ms},
		{"at 250 ms they end at 3.25 s", 250 * ms, 4, 500 * ms, 3750 * ms},
		{"at 1 s they end at 7 s", 1000 * ms, 4, 500 * ms, 7500 * ms},
	} {
		if got := dialWaitFor(tc.roundTrip, tc.resends, tc.gap); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := dialWait(0); got != tcpDialTimeout {
		t.Errorf("no round trip: %v, want %v", got, tcpDialTimeout)
	}
}
