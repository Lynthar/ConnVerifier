// Package idle measures how long a quiet TCP connection or UDP mapping can
// still carry a probe from the node to this host.
package idle

import (
	"cmp"
	"context"
	"net"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	TCPID         = "tcp-idle"
	UDPID         = "udp-idle"
	MethodVersion = 1
)

// Rungs are the idle intervals of the first round, shortest first.
var Rungs = [...]time.Duration{
	15 * time.Second, 30 * time.Second, 45 * time.Second, time.Minute,
	90 * time.Second, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute,
	5 * time.Minute, 7 * time.Minute, 10 * time.Minute, 15 * time.Minute,
	20 * time.Minute, 25 * time.Minute, 30 * time.Minute, 45 * time.Minute, time.Hour,
}

// Config is one family's idle measurement.
type Config struct {
	Until       time.Time // no rung may still be waiting then
	DialTimeout time.Duration
	Only        string // TCPID, UDPID, or empty for both
	// MaxIdle caps both rounds according to the node's idle grant. Zero adds no cap.
	// The node closes a TCP connection if its rung plus 30 s exceeds the grant
	// and drops a UDP request if its rung plus 10 s exceeds the grant.
	MaxIdle time.Duration

	// Tests replace the intervals, reply waits and sockets.
	ladder  []time.Duration
	tcpWait time.Duration
	udpWait time.Duration
	dial    nodeclient.DialFunc
	dialUDP func(context.Context, string) (net.Conn, error)
}

type outcome string

const (
	survived    outcome = "survived"
	lost        outcome = "lost" // UDP has no loss modes
	silent      outcome = "silent"
	closed      outcome = "closed"
	reset       outcome = "reset"
	dialFailed  outcome = "dial"
	nodeClosed  outcome = "node_closed"
	unanswered  outcome = "unanswered"
	nodeNotSent outcome = "node_not_sent"
	hostSlept   outcome = "host_slept"
	interrupted outcome = "interrupted"
)

func (o outcome) isLost() bool {
	return o == lost || o == silent || o == closed || o == reset
}

type rung struct {
	seq     uint32
	idle    time.Duration
	start   time.Time
	end     time.Time
	outcome outcome
}

// A series owns one protocol's results and its decision to open a second round.
type series struct {
	wait    time.Duration
	probe   func(context.Context, uint32, time.Duration) outcome
	rungs   []rung
	refined bool
}

// Measure runs the selected idle measurements on one family's stability session.
// An unselected protocol returns a zero Check.
func Measure(ctx context.Context, cfg Config, sess *nodeclient.Session, inv protocol.Invite, family string) (tcp, udp result.Check) {
	start := time.Now()
	if cfg.ladder == nil {
		cfg.ladder = Rungs[:]
	}
	if cfg.dial == nil {
		cfg.dial = netx.Dialer(cfg.DialTimeout, 0).DialContext
	}
	if cfg.dialUDP == nil {
		cfg.dialUDP = func(ctx context.Context, addr string) (net.Conn, error) { return netx.DialUDP(ctx, addr) }
	}
	cfg.tcpWait = cmp.Or(cfg.tcpWait, 35*time.Second)
	cfg.udpWait = cmp.Or(cfg.udpWait, 13*time.Second)
	t := series{wait: cfg.tcpWait}
	if cfg.Only != UDPID {
		t.probe = func(ctx context.Context, seq uint32, d time.Duration) outcome {
			return cfg.tcpRung(ctx, sess, uint64(seq), d)
		}
	}
	u := series{wait: cfg.udpWait}
	var unsupported string
	if cfg.Only != TCPID {
		addr, ok := inv.UDPAddr(sess.Addr)
		switch {
		case !ok:
			unsupported = "udp_idle.unsupported.invite_without_udp"
		case sess.Resp.Stamp == nil:
			unsupported = "udp_idle.unsupported.node_without_stamp"
		default:
			key := protocol.HoldKey(sess.Secret)
			u.probe = func(ctx context.Context, seq uint32, d time.Duration) outcome {
				return cfg.udpRung(ctx, addr, key, sess.Resp.Stamp.SSID, seq, d)
			}
		}
	}

	measureRungs(ctx, start, cfg, &t, &u)
	record, err := sess.Idle(ctx)
	if err == nil {
		reconcile(t.rungs, u.rungs, record)
	}
	elapsed := time.Since(start).Milliseconds()
	finish := func(id, transport string, rungs []rung, reason string) result.Check {
		if cfg.Only != "" && cfg.Only != id {
			return result.Check{}
		}
		c := newCheck(id, transport, family, sess, inv.Label)
		if err != nil {
			c.NotProven = append(c.NotProven, result.Message{Key: "idle.not_proven.no_record"})
		}
		finishCheck(&c, rungs, reason)
		c.ElapsedMs = elapsed
		return c
	}
	return finish(TCPID, "tcp", t.rungs, ""), finish(UDPID, "udp", u.rungs, unsupported)
}

func measureRungs(parent context.Context, start time.Time, cfg Config, tcp, udp *series) {
	ctx, cancel := context.WithDeadline(parent, cfg.Until)
	defer cancel()
	type completion struct {
		series *series
		rung   rung
	}
	done := make(chan completion)
	var seq uint32
	pending := 0
	launch := func(s *series, d time.Duration) {
		if cfg.MaxIdle != 0 && d > cfg.MaxIdle {
			return
		}
		seq++
		pending++
		r := rung{seq: seq, idle: d}
		go func() {
			r.start = time.Now()
			r.outcome = s.probe(ctx, r.seq, d)
			r.end = time.Now()
			if ctx.Err() != nil {
				r.outcome = interrupted
			}
			done <- completion{s, r}
		}()
	}
	for _, s := range []*series{tcp, udp} {
		for _, d := range cfg.ladder {
			if s.probe != nil && !start.Add(d+s.wait).After(cfg.Until) {
				launch(s, d)
			}
		}
	}

	sleep := sleepWatch{last: start, wall: start.Round(0)}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for pending > 0 {
		select {
		case <-tick.C:
			sleep.sample(time.Now())
		case c := <-done:
			pending--
			now := time.Now()
			sleep.sample(now) // a rung can finish on wake before the next tick
			sleep.exclude(&c.rung)
			s := c.series
			s.rungs = append(s.rungs, c.rung)
			if s.refined || !c.rung.outcome.isLost() {
				continue
			}
			s.refined = true
			if ctx.Err() != nil || now.Add(c.rung.idle+s.wait).After(cfg.Until) {
				continue
			}
			for _, d := range subdivisions(s.rungs, c.rung.idle) {
				launch(s, d)
			}
		}
	}
}

func subdivisions(rungs []rung, upper time.Duration) []time.Duration {
	var lower time.Duration
	for _, r := range rungs {
		if r.outcome == survived && r.idle < upper {
			lower = max(lower, r.idle)
		}
	}
	if lower == 0 {
		return nil
	}
	var ds []time.Duration
	for k := time.Duration(1); k <= 6; k++ {
		ds = append(ds, (lower + k*(upper-lower)/7).Round(time.Millisecond))
	}
	return ds
}

type sleepWindow struct{ start, end time.Time }

type sleepWatch struct {
	last, wall time.Time
	gaps       []sleepWindow
}

func (w *sleepWatch) sample(now time.Time) {
	wall := now.Round(0)
	if wall.Sub(w.wall)-now.Sub(w.last) > 5*time.Second {
		w.gaps = append(w.gaps, sleepWindow{w.last, now})
	}
	w.last, w.wall = now, wall
}

func (w *sleepWatch) exclude(r *rung) {
	for _, gap := range w.gaps {
		if r.start.Before(gap.end) && gap.start.Before(r.end) {
			r.outcome = hostSlept
			return
		}
	}
}
