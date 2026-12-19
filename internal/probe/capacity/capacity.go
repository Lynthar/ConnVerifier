// Package capacity holds a fixed pool of long-lived TCP connections against a node,
// heartbeating each one and recording how and when they drop. It opens a session
// on the node first, and every connection it makes counts against that session.
package capacity

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	maxStartRate  = 100000
	maxClients    = 1000000
	limiterTick   = 10 * time.Millisecond
	dialLogWindow = 10 * time.Second
	// sessionMargin is how long before the session's end the run stops, so the
	// node's CLOSE at expiry never lands on a connection still being measured.
	sessionMargin     = 5 * time.Second
	minIdleAsk        = 60 * time.Second
	defaultMinBackoff = 500 * time.Millisecond
	defaultMaxBackoff = time.Minute
)

// HoldID names the check in results.
const HoldID = "tcp-hold"

// HoldMethodVersion goes up with any change to a rule, a bucket, the heartbeat or
// the estimator.
const HoldMethodVersion = 6

// fdReserve is the descriptors a run needs besides its connections: stdio, the
// runtime's poller and the like.
const fdReserve = 32

// flowReserve is the flows below the system's flow limit a run stops at: the
// process's other sockets also count, and Mac runs failed about 70 below it.
const flowReserve = 128

type Config struct {
	node              string
	targetConnections int
	startRate         int
	heartbeat         time.Duration
	dialTimeout       time.Duration
	ioTimeout         time.Duration
	minBackoff        time.Duration
	maxBackoff        time.Duration
	duration          time.Duration
	logDrops          bool
	dial              nodeclient.DialFunc // nil: netx
}

// Hold-only defaults; HoldFlagsSet compares against them.
const (
	defaultHeartbeat = 30 * time.Second
	defaultIOTimeout = 5 * time.Second
)

// RegisterFlags binds the flags only the fixed-count check has; Use sets the rest.
func (cfg *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.DurationVar(&cfg.heartbeat, "heartbeat", defaultHeartbeat, "")
	fs.DurationVar(&cfg.ioTimeout, "io-timeout", defaultIOTimeout, "")
	fs.DurationVar(&cfg.minBackoff, "min-backoff", defaultMinBackoff, "")
	fs.DurationVar(&cfg.maxBackoff, "max-backoff", defaultMaxBackoff, "")
	fs.DurationVar(&cfg.duration, "duration", 0, "")
	fs.BoolVar(&cfg.logDrops, "log-drops", false, "")
}

// Use sets what the fixed-count check shares with the capacity command: the
// invite (-node), the number of connections (-hold), their pace and dial timeout.
func (cfg *Config) Use(node string, connections, rate int, dialTimeout time.Duration) {
	cfg.node, cfg.targetConnections, cfg.startRate, cfg.dialTimeout = node, connections, rate, dialTimeout
}

// HoldFlagsSet reports whether a flag only the fixed-count check takes differs
// from its default.
func (cfg Config) HoldFlagsSet() bool {
	return cfg.heartbeat != defaultHeartbeat || cfg.ioTimeout != defaultIOTimeout || cfg.duration != 0 ||
		cfg.minBackoff != defaultMinBackoff || cfg.maxBackoff != defaultMaxBackoff || cfg.logDrops
}

// invite resolves -node: an invite string, @FILE, or the environment variable.
func (cfg Config) invite() (protocol.Invite, error) { return nodeclient.ResolveInvite(cfg.node) }

// Validate reports the first setting that is out of range.
func (cfg Config) Validate() error {
	if _, err := cfg.invite(); err != nil {
		return err
	}
	switch {
	case cfg.targetConnections <= 0 || cfg.targetConnections > maxClients:
		return i18n.Errorf("config.capacity.clients", map[string]any{"max": maxClients})
	case cfg.startRate <= 0 || cfg.startRate > maxStartRate:
		return i18n.Errorf("config.capacity.start_rate", map[string]any{"max": maxStartRate})
	case cfg.heartbeat <= 0:
		return i18n.Errorf("config.capacity.heartbeat", nil)
	case cfg.dialTimeout <= 0:
		return i18n.Errorf("config.capacity.dial_timeout", nil)
	case cfg.ioTimeout <= 0:
		return i18n.Errorf("config.capacity.io_timeout", nil)
	case cfg.minBackoff <= 0:
		return i18n.Errorf("config.capacity.min_backoff", nil)
	case cfg.maxBackoff < cfg.minBackoff:
		return i18n.Errorf("config.capacity.max_backoff", nil)
	case cfg.heartbeat+cfg.ioTimeout > time.Duration(protocol.MaxIdleTimeoutS)*time.Second:
		return i18n.Errorf("config.capacity.idle_timeout", map[string]any{"max": protocol.MaxIdleTimeoutS})
	}
	return nil
}

// Notice describes what the run will do to the network, for the confirmation the
// user must give before a stress check starts. cfg must have passed Validate.
func (cfg Config) Notice() result.Message {
	inv, _ := cfg.invite()
	key := "tcp_hold.confirm.notice"
	if cfg.duration <= 0 {
		key = "tcp_hold.confirm.notice_until_stopped"
	}
	return result.Message{Key: key, Params: map[string]any{
		"node":        inv.Label,
		"addr":        inv.Addrs[0],
		"connections": cfg.targetConnections,
		"rate":        cfg.startRate,
		"duration_ms": cfg.duration.Milliseconds(),
	}}
}

// want is what the run asks the node for. The idle period covers a heartbeat plus
// its reply with room to spare; the duration leaves room for the stop margin.
func (cfg Config) want() protocol.Limits {
	w := protocol.Limits{
		Connections:  cfg.targetConnections,
		DialRate:     cfg.startRate,
		IdleTimeoutS: ceilSeconds(max(2*(cfg.heartbeat+cfg.ioTimeout), minIdleAsk)),
	}
	w.IdleTimeoutS = min(w.IdleTimeoutS, protocol.MaxIdleTimeoutS)
	if cfg.duration > 0 {
		w.DurationS = min(ceilSeconds(cfg.duration+2*sessionMargin), protocol.MaxDurationS)
	}
	return w
}

func ceilSeconds(d time.Duration) int { return int(math.Ceil(d.Seconds())) }

// Run asks the node for a session, holds the connection pool until ctx ends, the
// configured duration elapses or the session is about to end, and returns the
// check's result. It returns an error only when cfg is invalid.
func Run(ctx context.Context, cfg Config, version string) (c result.Check, err error) {
	if err := cfg.Validate(); err != nil {
		return result.Check{}, fmt.Errorf("invalid configuration: %w", err)
	}
	inv, _ := cfg.invite()
	dial := cfg.dial
	if dial == nil {
		dial = netx.Dialer(cfg.dialTimeout, 0).DialContext
	}
	start := time.Now()
	c = newCheck(cfg, inv.Addrs[0], inv.Label)
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()

	sess, err := nodeclient.Open(ctx, inv, dial, cfg.dialTimeout, version, protocol.SessionRequest{Check: protocol.CheckTCPCapacity, Want: cfg.want()})
	if err != nil {
		var se *nodeclient.Error
		if errors.As(err, &se) {
			nodeclient.Failed(&c, se)
			return c, nil
		}
		return result.Check{}, err
	}
	g := sess.Resp.Granted
	c.Path = newCheck(cfg, sess.Addr, inv.Label).Path
	setSession(c.Node, sess.Resp)

	if need := cfg.heartbeat + cfg.ioTimeout; time.Duration(g.IdleTimeoutS)*time.Second < need {
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		idleTooShort(&c, g, need)
		return c, nil
	}

	runCtx, cancel, nodeDeadline := runWindow(ctx, cfg.duration, start, sess.Created, g)
	stats := &Stats{rtt: newRttHistogram(), host: readHostLimits()}
	if c.Path.Family != "" {
		stats.family.Store(&c.Path.Family)
	}
	p := &pool{
		cfg:       cfg,
		addr:      sess.Addr,
		sessionID: sess.ID,
		secret:    sess.Secret,
		target:    min(cfg.targetConnections, g.Connections),
		rate:      min(cfg.startRate, g.DialRate),
		dial:      dial,
		stats:     stats,
	}
	f := p.run(runCtx)
	nodeCut := nodeDeadline && errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	cancel()
	c.Node.LoadEnd = nodeclient.EndLoad(sess.End()) // after every slot has closed its connection
	if c.Path.Family == "" {
		c.Path.Family = f.snap.family
	}
	finishCheck(&c, cfg, f, stats.rtt, runInfo{granted: g, nodeCut: nodeCut})
	return c, nil
}

// newCheck is the result before anything is known about the node beyond its invite.
func newCheck(cfg Config, addr, label string) result.Check {
	return result.Check{
		ID:            HoldID,
		MethodVersion: HoldMethodVersion,
		Path:          result.Path{Node: addr, Family: nodeclient.Family(addr), Protocol: "tcp"},
		Params:        cfg.params(),
		Metrics:       []result.Metric{},
		Node:          &result.NodeReport{Label: label},
	}
}

func setSession(n *result.NodeReport, resp protocol.SessionResponse) {
	g := resp.Granted
	n.Version = resp.Node.Version
	n.ObservedAddr = resp.ObservedAddr
	n.Granted = &result.Grant{Connections: g.Connections, DialRate: g.DialRate, DurationS: g.DurationS, IdleTimeoutS: g.IdleTimeoutS, StampRate: g.StampRate}
	n.LoadStart = nodeclient.Load(&resp.Node)
}

// runWindow ends the run at -duration or shortly before the session's granted
// length, whichever comes first, and reports whether the session's length won.
// It counts from the client's own clock, so clock skew with the node cannot matter.
func runWindow(ctx context.Context, duration time.Duration, start, created time.Time, g protocol.Limits) (context.Context, context.CancelFunc, bool) {
	granted := time.Duration(g.DurationS) * time.Second
	stopAt := created.Add(granted - min(sessionMargin, granted/5))
	if duration > 0 && start.Add(duration).Before(stopAt) {
		ctx, cancel := context.WithDeadline(ctx, start.Add(duration))
		return ctx, cancel, false
	}
	ctx, cancel := context.WithDeadline(ctx, stopAt)
	return ctx, cancel, true
}

// params records the settings the user asked for, with "until interrupted" as 0.
func (cfg Config) params() map[string]any {
	return map[string]any{
		"target_connections": cfg.targetConnections,
		"start_rate":         cfg.startRate,
		"heartbeat_ms":       cfg.heartbeat.Milliseconds(),
		"dial_timeout_ms":    cfg.dialTimeout.Milliseconds(),
		"io_timeout_ms":      cfg.ioTimeout.Milliseconds(),
		"min_backoff_ms":     cfg.minBackoff.Milliseconds(),
		"max_backoff_ms":     cfg.maxBackoff.Milliseconds(),
		"duration_ms":        max(cfg.duration, 0).Milliseconds(),
	}
}
