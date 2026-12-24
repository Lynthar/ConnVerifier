package stability

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/node"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

type memNode struct {
	cfg    Config
	inv    protocol.Invite
	sess   *nodeclient.Session
	pc     *memnet.PacketConn
	refuse atomic.Bool
}

func startNode(t *testing.T, stampRate int) *memNode {
	t.Helper()
	const addr = "192.0.2.10:7443"
	dir := filepath.Join(t.TempDir(), "node")
	limits := node.DefaultInviteLimits
	limits.MaxStampRate = 1000
	inv, err := node.CreateInvite(dir, "mem", []string{addr}, 7443, limits)
	if err != nil {
		t.Fatal(err)
	}
	var cfg node.Config
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfg.RegisterFlags(fs)
	if err := fs.Parse([]string{"-state-dir", dir}); err != nil {
		t.Fatal(err)
	}
	n := &memNode{inv: inv, pc: memnet.NewPacketConn(addr)}
	ln := memnet.NewListener()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- node.ServeOn(ctx, node.Sockets{TCP: ln, STAMP: n.pc}, cfg, "test-node") }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	control := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if n.refuse.Swap(false) {
			return nil, errors.New("control unavailable")
		}
		return ln.Dial(ctx, network, addr)
	}
	n.sess, err = nodeclient.Open(t.Context(), inv, control, time.Second, "client", protocol.SessionRequest{Check: protocol.CheckStability,
		Want: protocol.Limits{Connections: 32, DialRate: 64, DurationS: 300, IdleTimeoutS: 60, StampRate: stampRate}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.sess.End() })
	n.cfg = Config{DialTimeout: time.Second, window: 250 * time.Millisecond, baselineSpan: time.Second, echoRate: 180, echoWait: 100 * time.Millisecond,
		heartbeat: 250 * time.Millisecond, addressPeriod: 500 * time.Millisecond, routePeriod: 100 * time.Millisecond,
		dial: ln.Dial, dialUDP: func(context.Context, string) (net.Conn, error) { return n.pc.Dial(), nil },
		route: func(context.Context, string) (netenv.Route, error) {
			return netenv.Route{Interface: "eth0", Source: netip.MustParseAddr("192.0.2.20")}, nil
		}}
	return n
}

func (n *memNode) run(ctx context.Context, duration time.Duration) result.Check {
	n.cfg.Until = time.Now().Add(duration)
	return Monitor(ctx, n.cfg, n.sess, n.inv, "ipv4")
}

func TestConcurrentAddressQueriesUseFreshConnections(t *testing.T) {
	n := startNode(t, 10)
	type reply struct {
		record protocol.IdleResponse
		err    error
	}
	answers := make(chan reply, 2)
	for range 2 {
		go func() {
			r, err := n.sess.Idle(t.Context())
			answers <- reply{r, err}
		}()
	}
	seen := map[string]bool{n.sess.Resp.ObservedAddr: true}
	for range 2 {
		r := <-answers
		if r.err != nil || r.record.Client == "" || seen[r.record.Client] {
			t.Errorf("address %q, error %v, already observed %v", r.record.Client, r.err, seen)
		}
		seen[r.record.Client] = true
	}
}

func TestMonitorClean(t *testing.T) {
	n := startNode(t, 1000)
	var ticks, echoes int
	ctx := progress.With(t.Context(), func(e progress.Event) {
		if e.Check != ID || e.Family != "ipv4" || e.Kind != progress.Tick || e.EventCount != 0 {
			t.Errorf("unexpected progress %+v", e)
		}
		ticks++
		if e.P50Ms != nil && e.LossPct != nil && *e.LossPct == 0 {
			echoes++
		}
	})
	c := n.run(ctx, 2*time.Second)
	if c.Status != result.Pass || len(c.Events) != 0 || len(c.NotProven) != 0 || echoes == 0 {
		t.Fatalf("status %s, events %+v, ticks with echoes %d", c.Status, c.Events, echoes)
	}
	wantValue(t, c, "windows", float64(ticks))
	wantValue(t, c, "loss", 0)
	wantValue(t, c, "drops", 0)
	wantValue(t, c, "address.queries.failed", 0)
	if m := metric(t, c, "rtt.baseline"); m.Value == nil || m.Samples < 100 {
		t.Fatal(m)
	}
}

func TestMonitorOutageAndChangedSource(t *testing.T) {
	n := startNode(t, 1000)
	var windows []Window
	var recorded []result.Event
	n.cfg.OnWindow = func(w Window) { windows = append(windows, w) }
	n.cfg.OnEvent = func(e result.Event) { recorded = append(recorded, e) }
	start := time.Now()
	n.pc.Out = func(b []byte) [][]byte {
		elapsed := time.Since(start)
		if elapsed >= time.Second && elapsed < 2500*time.Millisecond {
			return nil
		}
		return [][]byte{b}
	}
	n.cfg.route = func(context.Context, string) (netenv.Route, error) {
		source := "192.0.2.20"
		if time.Since(start) >= time.Second {
			source = "192.0.2.21"
		}
		return netenv.Route{Interface: "eth0", Source: netip.MustParseAddr(source)}, nil
	}
	var announced []result.Event
	ctx := progress.With(t.Context(), func(e progress.Event) {
		if e.Kind == progress.TimelineEvent {
			announced = append(announced, e.Timeline)
		}
	})
	c := n.run(ctx, 3500*time.Millisecond)
	if c.Status != result.Warn || !reflect.DeepEqual(announced, recorded) {
		t.Fatalf("status %s, announced %+v, final %+v", c.Status, announced, c.Events)
	}
	wantValue(t, c, "unreachable.count", 1)
	wantValue(t, c, "route.changes", 1)
	wantValue(t, c, "windows", float64(len(windows)))
	var outageUpdates []result.Event
	for _, e := range recorded {
		if e.Kind == unreachable {
			outageUpdates = append(outageUpdates, e)
		}
	}
	if len(outageUpdates) != 2 || outageUpdates[0].DurationMs != 0 || outageUpdates[1].DurationMs == 0 {
		t.Fatalf("recorded outage: %+v", outageUpdates)
	}
	for _, e := range c.Events {
		switch e.Kind {
		case unreachable:
			if e.Open || e.DurationMs < 1000 || e.DurationMs > 1750 || e.Params["after_route"] != true {
				t.Error(e)
			}
		case route:
			if e.Params["from"] != "eth0 192.0.2.20" || e.Params["to"] != "eth0 192.0.2.21" {
				t.Error(e)
			}
		}
	}
}

type brokenHeartbeat struct{ net.Conn }

func (c brokenHeartbeat) Write(b []byte) (int, error) {
	if len(b) > 0 && b[0] == byte(protocol.TypePing) {
		return 0, errors.New("broken data connection")
	}
	return c.Conn.Write(b)
}

// stepped is t with its wall clock moved by d and its monotonic reading kept,
// as a reading taken before the wall clock was set by -d looks afterwards.
func stepped(t *testing.T, at time.Time, d time.Duration) time.Time {
	t.Helper()
	type layout struct {
		wall uint64
		ext  int64 // the monotonic reading
		loc  *time.Location
	}
	moved := at.Add(d)
	(*layout)(unsafe.Pointer(&moved)).ext = (*layout)(unsafe.Pointer(&at)).ext
	if moved.Sub(at) != 0 || moved.Round(0).Sub(at.Round(0)) != d {
		t.Fatal("time.Time is not laid out as this test assumes")
	}
	return moved
}

func TestWindowsWhenTheClockIsSetBack(t *testing.T) {
	start := stepped(t, time.Now(), time.Hour) // the clock was an hour ahead and has been set right
	clock := &runClock{base: start}
	out := make(chan window)
	go func() {
		defer close(out)
		sampleWindows(t.Context(), clock, start, start.Add(100*time.Millisecond), 20*time.Millisecond, out)
	}()
	left := start.UTC()
	for w := range out {
		if r := w.record(0); r.Start != left || r.End.Sub(r.Start) != 20*time.Millisecond {
			t.Errorf("window %v to %v, want 20 ms from %v", r.Start, r.End, left)
		}
		left = w.end.UTC()
	}
	if d := left.Sub(start.UTC()); d != 100*time.Millisecond {
		t.Errorf("the windows span %v", d)
	}
}

func TestRunClockFollowsTheClockForward(t *testing.T) {
	c := runClock{base: stepped(t, time.Now(), -time.Hour)} // as after an hour of sleep
	before := time.Now()
	at := c.now()
	if after := time.Now(); at.UTC().Before(before.UTC()) || at.UTC().After(after.UTC()) || at.Before(before) || at.After(after) {
		t.Errorf("reads %v between %v and %v", at, before, after)
	}
}

func TestMonitorWithoutEcho(t *testing.T) {
	for _, tc := range []struct {
		name        string
		port, grant int
	}{{"no UDP port", 0, 10}, {"no STAMP grant", 7443, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			n := startNode(t, tc.grant)
			var windows []Window
			n.cfg.OnWindow = func(w Window) { windows = append(windows, w) }
			n.inv.UDPPort = tc.port
			n.cfg.dialUDP = func(context.Context, string) (net.Conn, error) {
				t.Error("opened an ungranted echo socket")
				return nil, errors.New("no socket")
			}
			n.sess.Resp.ObservedAddr = "198.51.100.2:12345"
			n.refuse.Store(true)
			n.cfg.addressPeriod = 300 * time.Millisecond
			var attempts atomic.Int32
			dial := n.cfg.dial
			n.cfg.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := dial(ctx, network, addr)
				if attempts.Add(1) == 1 && err == nil {
					return brokenHeartbeat{c}, nil
				}
				return c, err
			}
			ctx := progress.With(t.Context(), func(e progress.Event) {
				if e.Kind == progress.Tick && (e.P50Ms != nil || e.LossPct != nil) {
					t.Error("reported echo measurements")
				}
			})
			c := n.run(ctx, 1500*time.Millisecond)
			if c.Status != result.Warn || len(c.NotProven) != 1 || c.NotProven[0].Key != "stability.not_proven.no_echo" ||
				len(c.Events) != 2 || attempts.Load() != 5 {
				t.Fatalf("status %s, events %+v, not proven %v, attempts %d", c.Status, c.Events, c.NotProven, attempts.Load())
			}
			wantValue(t, c, "drops.error", 1)
			wantValue(t, c, "address.queries.failed", 1)
			wantValue(t, c, "address.changes", 1)
			if !metric(t, c, "loss").Insufficient {
				t.Fatal("loss without echo")
			}
			for _, e := range c.Events {
				if e.Kind == drop {
					var drops uint64
					for _, w := range windows {
						if w.Drops > 0 && (e.At.Before(w.Start) || !e.At.Before(w.End)) {
							t.Errorf("drop %v outside its recorded window %+v", e.At, w)
						}
						drops += w.Drops
					}
					if drops != 1 {
						t.Errorf("recorded %d drops in windows", drops)
					}
				}
				if e.Kind == address && (e.Params["from"] != "198.51.100.2" || e.Params["to"] != "192.0.2.200") {
					t.Error(e)
				}
			}
		})
	}
}

func TestMonitorCancelJoinsWorkers(t *testing.T) {
	base := runtime.NumGoroutine()
	t.Run("cancel", func(t *testing.T) {
		n := startNode(t, 1000)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The route lookup and four heartbeat readers all wait for cancellation.
		n.cfg.route = func(ctx context.Context, _ string) (netenv.Route, error) {
			<-ctx.Done()
			return netenv.Route{}, ctx.Err()
		}
		n.cfg.echoWait = 5 * time.Second
		timer := time.AfterFunc(350*time.Millisecond, cancel)
		defer timer.Stop()
		start := time.Now()
		c := n.run(ctx, time.Minute)
		if time.Since(start) > 2*time.Second || c.ElapsedMs >= 2000 || len(c.Events) != 0 || metric(t, c, "loss").Samples == 0 {
			t.Fatalf("cancelled after %s: %+v", time.Since(start), c)
		}
	})
	t.Run("cancel during an echo write", func(t *testing.T) {
		n := startNode(t, 1000)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		client, peer := net.Pipe()
		defer peer.Close()
		n.cfg.dialUDP = func(context.Context, string) (net.Conn, error) {
			return cancelWrite{client, cancel}, nil
		}
		start := time.Now()
		c := n.run(ctx, 5*time.Second)
		if time.Since(start) > 2*time.Second || len(c.Events) != 0 || !metric(t, c, "loss").Insufficient {
			t.Fatalf("blocked or counted an unresolved send: elapsed %v, loss %+v", time.Since(start), metric(t, c, "loss"))
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines after cancellation: %d, before %d", runtime.NumGoroutine(), base)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type cancelWrite struct {
	net.Conn
	cancel context.CancelFunc
}

func (c cancelWrite) Write(b []byte) (int, error) {
	c.cancel()
	return c.Conn.Write(b)
}
