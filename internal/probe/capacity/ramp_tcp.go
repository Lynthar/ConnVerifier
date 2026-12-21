package capacity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const (
	rampHeartbeat = 10 * time.Second
	rampReply     = 5 * time.Second
	rampSessionS  = 3600
)

func (cfg RampConfig) validate() error {
	if cfg.Max <= 0 || cfg.Max > maxClients || cfg.Rate <= 0 || cfg.Rate > maxStartRate || cfg.DialTimeout <= 0 {
		return fmt.Errorf("max %d, rate %d, dial timeout %s out of range", cfg.Max, cfg.Rate, cfg.DialTimeout)
	}
	return nil
}

func (cfg RampConfig) timing() (heartbeat, reply time.Duration) {
	return cmp.Or(cfg.heartbeat, rampHeartbeat), cmp.Or(cfg.reply, rampReply)
}

// RunTCP finds how many TCP connections the path to inv's node holds at once:
// it opens them at cfg's pace until the path, this host or the node stops it,
// confirms the count and closes them all. It returns an error only for an invalid cfg.
func RunTCP(ctx context.Context, cfg RampConfig, inv protocol.Invite, version string) (c result.Check, err error) {
	if err := cfg.validate(); err != nil {
		return result.Check{}, fmt.Errorf("invalid configuration: %w", err)
	}
	heartbeat, reply := cfg.timing()
	start := time.Now()
	c = newRampCheck(tcpKind, cfg, inv.Addrs[0], inv.Label)
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()

	ctl := cfg.dial
	if ctl == nil {
		ctl = netx.Dialer(cfg.DialTimeout, 0).DialContext
	}
	var sources nodeclient.Sources
	sess, err := nodeclient.Open(ctx, inv, sources.Record(ctl), cfg.DialTimeout, version, protocol.SessionRequest{
		Check: protocol.CheckTCPCapacity,
		Want: protocol.Limits{
			Connections:  cfg.Max,
			DialRate:     cfg.Rate,
			DurationS:    rampSessionS,
			IdleTimeoutS: ceilSeconds(max(2*(heartbeat+reply), minIdleAsk)),
		},
	})
	if err != nil {
		if se, ok := errors.AsType[*nodeclient.Error](err); ok {
			nodeclient.Failed(&c, se)
			return c, nil
		}
		return result.Check{}, err
	}
	c.Path = newRampCheck(tcpKind, cfg, sess.Addr, inv.Label).Path
	g := sess.Resp.Granted

	stats := &Stats{rtt: newRttHistogram(), host: readHostLimits()}
	p := &tcpRamp{
		addr: sess.Addr, id: sess.ID, secret: sess.Secret, heartbeat: heartbeat, reply: reply,
		dialFrom: cfg.dialFrom, dialTimeout: cfg.DialTimeout, stats: stats,
	}
	addrs := cfg.LocalAddrs
	if len(addrs) == 0 {
		addrs = []netip.Addr{sourceAddr(sources.Of(sess.Addr), sess.Addr)}
	}
	first, last, known := netenv.EphemeralRange()
	granted := time.Duration(g.DurationS) * time.Second
	stopAt := sess.Created.Add(granted - min(sessionMargin, granted/5))
	r := newRamp(p, newPortPool(addrs, first, last, known), min(cfg.Max, g.Connections),
		min(cfg.Rate, g.DialRate), stats.host, stopAt, c.Path.Family)
	s := r.run(ctx)
	s.host = stats.host
	s.late = atomic.LoadUint64(&stats.lateAcks)
	end := sess.End() // after every connection is closed: the other order turns its CLOSE into drops
	finishRampCheck(&c, tcpKind, cfg, s, stats.rtt, sess.Resp, end)
	return c, nil
}

// sourceAddr is the control connection's local address, or the unspecified
// address of the node's family when it is not known.
func sourceAddr(local netip.Addr, node string) netip.Addr {
	if local.IsValid() {
		return local
	}
	if nodeclient.Family(node) == "ipv6" {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

// tcpRamp opens data-plane connections from chosen source ports and heartbeats them.
type tcpRamp struct {
	addr        string
	id          [16]byte
	secret      []byte
	heartbeat   time.Duration
	reply       time.Duration
	dialFrom    func(ctx context.Context, local netip.AddrPort, remote string) (net.Conn, error)
	dialTimeout time.Duration
	stats       *Stats
}

type tcpUnit struct{ conn net.Conn }

// close resets the connection: no TIME_WAIT here, and a router frees its entry at once.
func (u tcpUnit) close() {
	if tc, ok := u.conn.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	u.conn.Close()
}

func (p *tcpRamp) check() string { return TCPID }

func (p *tcpRamp) open(ctx context.Context, local netip.AddrPort) (unit, outcome, error) {
	dial := func(ctx context.Context, _, remote string) (net.Conn, error) {
		if p.dialFrom != nil {
			return p.dialFrom(ctx, local, remote)
		}
		return netx.DialTCPFrom(ctx, local, remote, p.dialTimeout)
	}
	conn, fail := echo.OpenData(ctx, dial, p.addr, p.id, p.secret, p.reply)
	if fail == nil {
		return tcpUnit{conn}, opened, nil
	}
	switch {
	case fail.Kind == "dial":
		return nil, dialOutcome(fail.Err), fail.Err
	case fail.Kind == "reject" || fail.Reject.Type == protocol.TypeClose:
		switch fail.Reject.Reason {
		case protocol.ReasonBusy:
			return nil, rejectBusy, nil
		case protocol.ReasonQuota:
			return nil, rejectQuota, nil
		case protocol.ReasonAuth, protocol.ReasonVersion:
			return nil, rejectAuth, nil
		}
		return nil, rejectOther, nil
	}
	return nil, netHandshake, fail.Err
}

// dialOutcome classifies a failed TCP connect.
func dialOutcome(err error) outcome {
	switch {
	case netx.IsPortTaken(err):
		return portTaken
	case netx.IsClientResource(err):
		return hostResource
	case isTimeout(err):
		return netTimeout
	case netx.IsUnreachable(err):
		return netUnreachable
	case netx.IsRefused(err), netx.IsReset(err):
		return netReset
	}
	return netOther
}

func (p *tcpRamp) keep(ctx context.Context, u unit) {
	Maintain(ctx, u.(tcpUnit).conn, p.heartbeat, p.reply, p.reply, p.stats)
}

// confirmWait is one heartbeat and its reply with the grace: a connection still
// open then has answered a heartbeat sent after the round began, or it would have broken.
func (p *tcpRamp) confirmWait() time.Duration { return p.heartbeat + 2*p.reply }

// answeredSince holds for every connection still open: one admitted after t
// was answered by its ACCEPT, one held since before by a heartbeat (confirmWait).
func (p *tcpRamp) answeredSince(unit, time.Time) bool { return true }
