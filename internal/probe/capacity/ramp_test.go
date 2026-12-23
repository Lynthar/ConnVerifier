package capacity

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// fakePath is a path for the ramp's control loop: it admits up to limit units,
// pushes the oldest out when evict is set, lets perSec opens a second through
// (bursts of 20), and runs then once when the opens reach after.
type fakePath struct {
	mu     sync.Mutex
	limit  int
	evict  bool
	perSec float64
	tokens float64
	last   time.Time
	fail   outcome // when not opened, every open ends this way
	failAt outcome // from the open that reaches after on, fail is this
	live   []*fakeUnit
	opens  int
	after  int
	then   func(p *fakePath)
}

type fakeUnit struct {
	path *fakePath
	gone chan struct{}
	once sync.Once
}

func (u *fakeUnit) close() { u.drop(0) }

// drop ends the unit after delay, as a reset (0) or a silent loss noticed later.
func (u *fakeUnit) drop(delay time.Duration) {
	u.once.Do(func() {
		p := u.path
		p.mu.Lock()
		p.live = slices.DeleteFunc(p.live, func(v *fakeUnit) bool { return v == u })
		p.mu.Unlock()
		time.AfterFunc(delay, func() { close(u.gone) })
	})
}

func (p *fakePath) check() string { return TCPID }

func (p *fakePath) open(ctx context.Context, _ netip.AddrPort) (unit, outcome, error) {
	p.mu.Lock()
	if p.fail != opened {
		p.mu.Unlock()
		return nil, p.fail, nil
	}
	if p.perSec > 0 {
		now := time.Now()
		if p.last.IsZero() {
			p.tokens = 20
		} else {
			p.tokens = min(20, p.tokens+now.Sub(p.last).Seconds()*p.perSec)
		}
		p.last = now
		if p.tokens < 1 {
			p.mu.Unlock()
			return nil, netTimeout, nil
		}
		p.tokens--
	}
	if p.limit > 0 && len(p.live) >= p.limit && !p.evict {
		p.mu.Unlock()
		return nil, netTimeout, nil
	}
	u := &fakeUnit{path: p, gone: make(chan struct{})}
	p.live = append(p.live, u)
	var oldest *fakeUnit
	if p.evict && len(p.live) > p.limit {
		oldest, p.live = p.live[0], p.live[1:] // under the lock, or two opens push out the same one
	}
	p.opens++
	if p.opens == p.after && p.failAt != opened {
		p.fail = p.failAt
	}
	then := p.then
	if p.opens != p.after {
		then = nil
	}
	p.mu.Unlock()
	if oldest != nil {
		oldest.drop(0)
	}
	if then != nil {
		then(p)
	}
	return u, opened, nil
}

func (p *fakePath) keep(ctx context.Context, u unit) {
	select {
	case <-ctx.Done():
	case <-u.(*fakeUnit).gone:
	}
}

func (p *fakePath) confirmWait() time.Duration         { return 50 * time.Millisecond }
func (p *fakePath) answeredSince(unit, time.Time) bool { return true }
func (p *fakePath) units() []*fakeUnit                 { p.mu.Lock(); defer p.mu.Unlock(); return slices.Clone(p.live) }
func (p *fakePath) failFrom(o outcome)                 { p.mu.Lock(); p.fail = o; p.mu.Unlock() }
func testPool(ports int) *portPool {
	p := &portPool{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.200")}, next: []int{0}}
	for i := range ports {
		p.order = append(p.order, uint16(1024+i))
	}
	return p
}
func runFake(ctx context.Context, p *fakePath, ceiling, rate int) rampSnapshot {
	return runFakeOn(ctx, p, testPool(60000), ceiling, rate, 0, time.Minute)
}

func runFakeOn(ctx context.Context, p *fakePath, ports *portPool, ceiling, rate int, fdLimit uint64, session time.Duration) rampSnapshot {
	return newRamp(p, ports, ceiling, rate, hostLimits{fdLimit: fdLimit}, time.Now().Add(session), "ipv4").run(ctx)
}

func TestRampStops(t *testing.T) {
	for _, tt := range []struct {
		name    string
		path    *fakePath
		ceiling int
		rate    int
		stop    rampLimit
		active  int // -1: not checked
	}{
		{"the path refuses new units", &fakePath{limit: 50}, 1000, 2000, limitNetwork, 50},
		{"the ceiling comes first", &fakePath{}, 30, 2000, limitCeiling, 30},
		{"old units are pushed out", &fakePath{limit: 40, evict: true}, 1000, 2000, limitEviction, -1},
		{"every unit is reset at once", &fakePath{after: 30, then: func(p *fakePath) {
			p.failFrom(netReset)
			for _, u := range p.units() {
				u.drop(0)
			}
		}}, 1000, 2000, limitBroken, -1},
		{"every unit goes silent", &fakePath{after: 30, then: func(p *fakePath) {
			p.failFrom(netTimeout)
			for _, u := range p.units() {
				u.drop(time.Duration(rand.Int64N(int64(40 * time.Millisecond))))
			}
		}}, 1000, 2000, limitBroken, -1},
		{"the pace stays refused", &fakePath{perSec: 100}, 100000, 2000, limitRate, -1},
		{"this host runs out", &fakePath{after: 20, failAt: hostResource}, 1000, 2000, limitHostResource, 20},
		{"the node is full", &fakePath{after: 15, failAt: rejectBusy}, 1000, 2000, limitNodeBusy, 15},
		{"the node's quota", &fakePath{after: 15, failAt: rejectQuota}, 1000, 2000, limitNodeQuota, 15},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := runtime.NumGoroutine()
			s := runFake(t.Context(), tt.path, tt.ceiling, tt.rate)
			if s.stop != tt.stop || (tt.active >= 0 && s.active != int64(tt.active)) {
				t.Fatalf("stop %s with %d held; want %s with %d (%+v)", s.stop, s.active, tt.stop, tt.active, s)
			}
			if n := len(tt.path.units()); n != 0 {
				t.Errorf("%d units left open", n)
			}
			waitGoroutines(t, base)
		})
	}
}

// Pushed out, the count is what stays up once nothing more is added.
func TestRampEvictionCountsWhatStays(t *testing.T) {
	s := runFake(t.Context(), &fakePath{limit: 40, evict: true}, 1000, 2000)
	if s.stop != limitEviction || s.active != 40 || s.evicted < rampEvictions {
		t.Fatalf("%+v", s)
	}
}

// A pace the path refuses halves, and once it is slow enough the count limit shows.
func TestRampHalvesThePace(t *testing.T) {
	s := runFake(t.Context(), &fakePath{perSec: 300, limit: 200}, 100000, 1000)
	if s.stop != limitNetwork || s.active != 200 || s.halvings == 0 || s.finalRate > 500 {
		t.Fatalf("stop %s, %d held, %d halvings, final pace %d", s.stop, s.active, s.halvings, s.finalRate)
	}
	s = runFake(t.Context(), &fakePath{perSec: 100}, 100000, 2000)
	if s.stop != limitRate || s.halvings != rampHalvings || s.finalRate != 250 {
		t.Fatalf("stop %s, %d halvings, final pace %d", s.stop, s.halvings, s.finalRate)
	}
}

func TestRampHostLimits(t *testing.T) {
	s := runFakeOn(t.Context(), &fakePath{}, testPool(25), 1000, 2000, 0, time.Minute)
	if s.stop != limitHostPorts || s.active != 25 || s.portsUsed != 25 {
		t.Fatalf("ports: %+v", s)
	}
	s = runFakeOn(t.Context(), &fakePath{}, testPool(60000), 1000, 2000, fdReserve+40, time.Minute)
	if s.stop != limitHostFD || s.active > 40 {
		t.Fatalf("descriptors: %+v", s)
	}
	s = newRamp(&fakePath{}, testPool(60000), 1000, 2000, hostLimits{flowLimit: flowReserve + 40}, time.Now().Add(time.Minute), "ipv4").run(t.Context())
	if s.stop != limitHostFlows || s.active > 40 {
		t.Fatalf("flows: %+v", s)
	}
}

func TestRampEndsWithTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := &fakePath{after: 20, then: func(*fakePath) { cancel() }}
	s := runFake(ctx, p, 1000, 200)
	if s.stop != limitInterrupted || s.active < 10 || s.active > 20 { // the last few may still be opening
		t.Fatalf("interrupted: %+v", s)
	}
	s = runFakeOn(t.Context(), &fakePath{}, testPool(60000), 1000, 50, 0, 200*time.Millisecond)
	if s.stop != limitSession || s.active == 0 || s.active >= 1000 {
		t.Fatalf("session: %+v", s)
	}
}

func TestPortPoolOrder(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	p := newPortPool([]netip.Addr{a, b}, 2000, 65000, true)
	var got []netip.AddrPort
	for {
		ap, ok := p.take()
		if !ok {
			break
		}
		got = append(got, ap)
	}
	if len(got) != 2*(65535-1024+1) {
		t.Fatalf("%d sources", len(got))
	}
	for i, want := range []netip.AddrPort{
		netip.AddrPortFrom(a, 1024), netip.AddrPortFrom(b, 1024), netip.AddrPortFrom(a, 1025),
	} {
		if got[i] != want {
			t.Errorf("source %d = %v, want %v", i, got[i], want)
		}
	}
	outside := 2 * ((2000 - 1024) + (65535 - 65000))
	if got[outside-2].Port() != 65535 || got[outside].Port() != 2000 || got[len(got)-1].Port() != 65000 {
		t.Errorf("the ephemeral range does not come last: %v %v %v", got[outside-2], got[outside], got[len(got)-1])
	}
	q := newPortPool([]netip.Addr{a}, 0, 0, false)
	if ap, _ := q.take(); ap.Port() != 1024 {
		t.Errorf("unknown range starts at %v", ap)
	}
	for range 49152 - 1024 - 1 {
		q.take()
	}
	if ap, _ := q.take(); ap.Port() != 49152 {
		t.Errorf("unknown range: the dynamic range starts at %v", ap)
	}
}

// pathDial is a path in front of the in-memory node: it lets limit connections
// through at once and times out the rest.
type pathDial struct {
	mu    sync.Mutex
	dial  func(context.Context, string, string) (net.Conn, error)
	limit int
	live  int
}

type pathConn struct {
	net.Conn
	p    *pathDial
	once sync.Once
}

func (c *pathConn) Close() error {
	c.once.Do(func() { c.p.mu.Lock(); c.p.live--; c.p.mu.Unlock() })
	return c.Conn.Close()
}

func (p *pathDial) dialFrom(ctx context.Context, _ netip.AddrPort, remote string) (net.Conn, error) {
	p.mu.Lock()
	if p.limit > 0 && p.live >= p.limit {
		p.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	p.live++
	p.mu.Unlock()
	c, err := p.dial(ctx, "tcp", remote)
	if err != nil {
		p.mu.Lock()
		p.live--
		p.mu.Unlock()
		return nil, err
	}
	return &pathConn{Conn: c, p: p}, nil
}

func memRamp(n memNode, limit, max int) (RampConfig, protocol.Invite) {
	inv, _ := protocol.ParseInvite(n.invite)
	cfg := DefaultRamp()
	cfg.Max, cfg.Rate = max, 1000
	cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := n.dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return onClient{c}, nil
	}
	cfg.dialFrom = (&pathDial{dial: n.dial, limit: limit}).dialFrom
	cfg.heartbeat, cfg.reply = 100*time.Millisecond, 50*time.Millisecond
	return cfg, inv
}

// onClient gives an in-memory connection the client host's address, as a socket would.
type onClient struct{ net.Conn }

func (onClient) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.200:40000"))
}

func TestRunTCPAgainstNode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		flags   []string
		limit   int
		max     int
		status  result.Status
		reason  string
		count   float64
		atLeast bool
	}{
		{"the path's limit", nil, 25, 200, result.Pass, "network", 25, false},
		{"the ceiling", nil, 0, 15, result.Pass, "ceiling", 15, true},
		{"the node's limit", []string{"-max-conns", "12"}, 0, 30, result.Warn, "node_busy", 12, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := runtime.NumGoroutine()
			n := startNode(t, node.DefaultInviteLimits, tt.flags...)
			cfg, inv := memRamp(n, tt.limit, tt.max)
			c, err := RunTCP(t.Context(), cfg, inv, "vtest")
			n.stop()
			if err != nil {
				t.Fatal(err)
			}
			if c.Status != tt.status || len(c.Inferences) == 0 || c.Inferences[0].Key != "tcp_capacity.limit."+tt.reason {
				t.Fatalf("status %s, inferences %v, error %+v", c.Status, c.Inferences, c.Error)
			}
			m := c.Metrics[0]
			if m.ID != "connections.max" || m.Value == nil || *m.Value != tt.count || m.AtLeast != tt.atLeast {
				t.Fatalf("connections.max = %+v", m)
			}
			if c.Node.LoadEnd == nil || c.Node.LoadEnd.Connections != 0 || c.Node.LoadEnd.Sessions != 0 {
				t.Fatalf("session not released: %+v", c.Node.LoadEnd)
			}
			waitGoroutines(t, base)
		})
	}
}
