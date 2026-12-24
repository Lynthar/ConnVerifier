// Package stability monitors one path for changes in reachability, loss,
// round-trip time, long-lived connections, public address and route.
package stability

import (
	"cmp"
	"context"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

const (
	ID            = "stability"
	MethodVersion = 1
)

type Config struct {
	Until       time.Time
	DialTimeout time.Duration
	OnWindow    func(Window)       // called once per resolved window on the observer
	OnEvent     func(result.Event) // later snapshots with the same At and Kind update the interval

	window, baselineSpan       time.Duration
	echoRate                   int
	echoWait, heartbeat        time.Duration
	addressPeriod, routePeriod time.Duration
	dial                       nodeclient.DialFunc
	dialUDP                    func(context.Context, string) (net.Conn, error)
	route                      func(context.Context, string) (netenv.Route, error)
}

func (cfg *Config) defaults() {
	cfg.window = cmp.Or(cfg.window, 10*time.Second)
	cfg.baselineSpan = cmp.Or(cfg.baselineSpan, 2*time.Minute)
	cfg.echoRate = cmp.Or(cfg.echoRate, 5)
	cfg.echoWait = cmp.Or(cfg.echoWait, 2*time.Second)
	cfg.heartbeat = cmp.Or(cfg.heartbeat, 30*time.Second)
	cfg.addressPeriod = cmp.Or(cfg.addressPeriod, time.Minute)
	cfg.routePeriod = cmp.Or(cfg.routePeriod, 10*time.Second)
	if cfg.dial == nil {
		cfg.dial = netx.Dialer(cfg.DialTimeout, 0).DialContext
	}
	if cfg.dialUDP == nil {
		cfg.dialUDP = func(ctx context.Context, addr string) (net.Conn, error) { return netx.DialUDP(ctx, addr) }
	}
	if cfg.route == nil {
		cfg.route = netenv.RouteTo
	}
}

// Monitor watches the path to sess until cfg.Until or ctx ends and returns the check.
func Monitor(ctx context.Context, cfg Config, sess *nodeclient.Session, inv protocol.Invite, family string) result.Check {
	cfg.defaults()
	start := time.Now()
	clock := &runClock{base: start}
	duration := max(0, cfg.Until.Sub(start))
	run, stop := context.WithDeadline(ctx, cfg.Until)
	defer stop()
	var workers sync.WaitGroup
	stream, echoDone := cfg.startEcho(ctx, run, sess, inv)

	updates := make(chan window, 1)
	var pointMu sync.Mutex
	var points []result.Event
	point := func(e result.Event) {
		// Publish the timestamp under the same lock the observer takes at each
		// window, so a drop before its boundary is counted even if disk I/O stalls.
		pointMu.Lock()
		e.At = clock.now()
		points = append(points, e)
		pointMu.Unlock()
		select {
		case updates <- window{}:
		default: // the pending update will also collect these points
		}
	}
	// A quarter heartbeat apart, so their heartbeats spread over the interval: an
	// outage meets one within a quarter of it rather than all four at once.
	for i := range 4 {
		workers.Go(func() {
			delay := time.NewTimer(time.Duration(i) * cfg.heartbeat / 4)
			defer delay.Stop()
			select {
			case <-run.Done():
				return
			case <-delay.C:
			}
			cfg.watchConnection(run, sess, point)
		})
	}
	var failed uint64
	workers.Go(func() { failed = cfg.watchAddress(run, sess, point) })
	workers.Go(func() { cfg.watchRoute(run, sess.Addr, point) })

	wait := cfg.echoWait
	if stream == nil {
		wait = 0
	}
	bounds := make(chan window, 1+wait/cfg.window)
	workers.Go(func() {
		defer close(bounds)
		sampleWindows(run, clock, start, cfg.Until, cfg.window, bounds)
	})
	workers.Go(func() {
		for w := range bounds {
			observed := w.end.Add(wait)
			timer := time.NewTimer(time.Until(observed))
			select {
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
			w.mature = true
			if ctx.Err() != nil && stream != nil {
				<-echoDone
				if stream.End.Before(observed) {
					observed, w.mature = stream.End, false
				}
			}
			if stream != nil {
				w.sent, w.rtt = stream.Window(w.start, w.end, observed, wait)
			}
			updates <- w
		}
		if echoDone != nil {
			<-echoDone
		}
	})
	go func() { workers.Wait(); close(updates) }()

	t := timeline{baselineSpan: cfg.baselineSpan, onWindow: cfg.OnWindow}
	t.onEvent = func(e result.Event) {
		if cfg.OnEvent != nil {
			cfg.OnEvent(e)
		}
		progress.Send(ctx, progress.Event{Kind: progress.TimelineEvent, Check: ID, Family: family, Timeline: e})
	}
	end := start
	for w := range updates {
		pointMu.Lock()
		batch := points
		points = nil
		pointMu.Unlock()
		for _, e := range batch {
			t.point(e)
		}
		if w.end.IsZero() {
			continue
		}
		t.observe(w)
		end = w.end
		tick := progress.Event{Kind: progress.Tick, Check: ID, Family: family, Elapsed: end.Sub(start),
			Duration: duration, EventCount: len(t.events)}
		if !w.invalid && w.sent > 0 {
			tick.LossPct = result.Share("", w.lost(), w.sent).Value
			if stats.Sufficient(uint64(len(w.rtt)), 950) {
				tick.P50Ms = result.Millis("", stats.Quantile(w.rtt, 500), uint64(len(w.rtt))).Value
			}
		}
		progress.Send(ctx, tick)
	}
	t.finish(end)
	c := result.Check{ID: ID, MethodVersion: MethodVersion, Path: result.Path{Node: sess.Addr, Family: family, Protocol: "tcp+udp"},
		Node: &result.NodeReport{Label: inv.Label, Version: sess.Resp.Node.Version}, Params: map[string]any{
			"duration_ms": duration.Milliseconds(), "rate_per_s": cfg.echoRate, "reply_wait_ms": cfg.echoWait.Milliseconds(),
			"heartbeat_ms": cfg.heartbeat.Milliseconds(), "window_ms": cfg.window.Milliseconds(),
		}}
	if stream == nil {
		c.NotProven = []result.Message{{Key: "stability.not_proven.no_echo"}}
	}
	t.check(&c, end.Sub(start), failed)
	return c
}

func (cfg Config) startEcho(ctx, run context.Context, sess *nodeclient.Session, inv protocol.Invite) (*echo.UDPRun, <-chan struct{}) {
	addr, ok := inv.UDPAddr(sess.Addr)
	if !ok || sess.Resp.Stamp == nil {
		return nil, nil
	}
	conn, err := cfg.dialUDP(run, addr)
	if err != nil {
		return nil, nil
	}
	stream := &echo.UDPRun{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		conn.SetWriteDeadline(cfg.Until)
		stop := context.AfterFunc(run, func() { conn.SetWriteDeadline(time.Now()) })
		defer stop()
		duration := max(0, time.Until(cfg.Until))
		n := int(math.Round(float64(cfg.echoRate) * duration.Seconds()))
		offsets := echo.Schedule(n, duration, rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64())))
		stream.Run(ctx, conn, sess.Secret, sess.Resp.Stamp.SSID, offsets, run.Done(), cfg.echoWait)
	}()
	return stream, done
}

// runClock reads the time for what one run records. After the wall clock is set
// back, its readings go on from the earlier ones, so no window ends before it
// starts and events stay inside theirs; after a sleep they follow the wall clock.
type runClock struct {
	mu   sync.Mutex
	base time.Time
}

func (c *runClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := time.Now()
	steady := c.base.Add(t.Sub(c.base))
	if t.Round(0).After(steady.Round(0)) {
		c.base = t
		return t
	}
	return steady
}

// Sample host validity at the send-window boundaries, independently of the
// reply wait. A cancellation also closes the last partial window.
func sampleWindows(ctx context.Context, clock *runClock, start, until time.Time, period time.Duration, out chan<- window) {
	lag := netenv.StartLag(10*time.Millisecond, echo.DefaultSlipLimit)
	defer lag.Stop()
	var ticks, late uint64
	var sleep netenv.SleepWatch
	sleep.Sample(start)
	for left := start; left.Before(until); {
		right := left.Add(period)
		if right.After(until) {
			right = until
		}
		timer := time.NewTimer(time.Until(right))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		sleep.Sample(time.Now())
		now := clock.now()
		if ctx.Err() != nil && now.Before(until) {
			until = now
			if right.After(until) {
				right = until
			}
		}
		right = now.Add(right.Sub(now)) // the aligned boundary, at the wall time the run has reached
		if !left.Before(right) {
			return
		}
		n, l := lag.Counts()
		host := traffic.HostWindow{Ticks: n - ticks, Late: l - late}
		out <- window{start: left, end: right, invalid: host.Lagging() || sleep.Overlaps(left, right)}
		ticks, late = n, l
		left = right
	}
}

func (cfg Config) watchConnection(ctx context.Context, sess *nodeclient.Session, point func(result.Event)) {
	var slot capacity.Slot
	for ctx.Err() == nil {
		var survived bool
		var floor time.Duration
		conn, fail := echo.OpenData(ctx, cfg.dial, sess.Addr, sess.ID, sess.Secret, cfg.DialTimeout)
		if fail != nil {
			floor = time.Duration(fail.Reject.RetryAfterS) * time.Second
		} else {
			var err error
			survived, err = capacity.Maintain(ctx, conn, cfg.heartbeat, 5*time.Second, 0, nil)
			if ctx.Err() != nil {
				conn.Close()
				return
			}
			bucket, reason := capacity.DropReason(err)
			params := map[string]any{"bucket": bucket}
			if bucket == "node_closed" {
				params["reason"] = reason.String()
			}
			point(result.Event{Kind: drop, Params: params})
			conn.Close()
		}
		timer := time.NewTimer(slot.RetryDelay(survived, floor))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (cfg Config) watchAddress(ctx context.Context, sess *nodeclient.Session, point func(result.Event)) uint64 {
	prev, _ := netip.ParseAddrPort(sess.Resp.ObservedAddr)
	var failed uint64
	tick := time.NewTicker(cfg.addressPeriod)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return failed
		case <-tick.C:
		}
		record, err := sess.Idle(ctx)
		if ctx.Err() != nil {
			return failed
		}
		next, parseErr := netip.ParseAddrPort(record.Client)
		if err != nil || parseErr != nil {
			failed++
			continue
		}
		from, to := prev.Addr().Unmap(), next.Addr().Unmap()
		if from.IsValid() && from != to {
			point(result.Event{Kind: address, Params: map[string]any{"from": from.String(), "to": to.String()}})
		}
		prev = next
	}
}

func (cfg Config) watchRoute(ctx context.Context, addr string, point func(result.Event)) {
	var previous string
	tick := time.NewTicker(cfg.routePeriod)
	defer tick.Stop()
	for ctx.Err() == nil {
		if r, err := cfg.route(ctx, addr); err == nil {
			next := r.Interface + " " + r.Source.String()
			if previous != "" && previous != next {
				point(result.Event{Kind: route, Params: map[string]any{"from": previous, "to": next}})
			}
			previous = next
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
