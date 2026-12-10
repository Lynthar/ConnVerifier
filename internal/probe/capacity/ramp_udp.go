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

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

const UDPID = "udp-capacity"
const UDPMethodVersion = 1

const (
	udpReply = 2 * time.Second // each try's wait for an echo
	udpTries = 3               // tries per exchange: three losses in a row break a mapping
)

// RunUDP finds how many UDP mappings the path to inv's node holds at once, as
// RunTCP does for connections: each mapping is a socket of its own that the node
// echoes. It returns an error only for an invalid cfg.
func RunUDP(ctx context.Context, cfg RampConfig, inv protocol.Invite, version string) (c result.Check, err error) {
	if err := cfg.validate(); err != nil {
		return result.Check{}, fmt.Errorf("invalid configuration: %w", err)
	}
	heartbeat, reply := cmp.Or(cfg.heartbeat, rampHeartbeat), cmp.Or(cfg.reply, udpReply)
	start := time.Now()
	c = newRampCheck(udpKind, cfg, inv.Addrs[0], inv.Label)
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()

	ctl := cfg.dial
	if ctl == nil {
		ctl = netx.Dialer(cfg.DialTimeout, 0).DialContext
	}
	var sources nodeclient.Sources
	sess, err := nodeclient.Open(ctx, inv, sources.Record(ctl), cfg.DialTimeout, version, protocol.SessionRequest{
		Check: protocol.CheckUDPCapacity,
		Want: protocol.Limits{
			Connections:  cfg.Max,
			DialRate:     cfg.Rate,
			DurationS:    rampSessionS,
			IdleTimeoutS: ceilSeconds(minIdleAsk),
			StampRate:    min(cfg.Max/5+udpTries*cfg.Rate, protocol.MaxStampRate),
		},
	})
	if err != nil {
		if se, ok := errors.AsType[*nodeclient.Error](err); ok {
			nodeclient.Failed(&c, se)
			return c, nil
		}
		return result.Check{}, err
	}
	c.Path = newRampCheck(udpKind, cfg, sess.Addr, inv.Label).Path
	g := sess.Resp.Granted
	addr, hasPort := inv.UDPAddr(sess.Addr)
	if !hasPort || sess.Resp.Stamp == nil || g.StampRate == 0 {
		setSession(c.Node, sess.Resp)
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = result.Unsupported
		key := "udp_capacity.unsupported.node_without_echo"
		if !hasPort {
			key = "udp_capacity.unsupported.invite_without_udp"
		}
		c.Warnings = append(c.Warnings, msg(key, nil))
		return c, nil
	}

	// Keepalives take at most half the echo rate granted, opens with their retries the rest.
	perMapping := float64(time.Second) / float64(heartbeat)
	ceiling := min(cfg.Max, g.Connections, max(1, int(float64(g.StampRate)/2/perMapping)))
	rate := min(cfg.Rate, g.DialRate, max(1, (g.StampRate-int(float64(ceiling)*perMapping))/udpTries))

	p := &udpRamp{
		addr: addr, key: protocol.EchoKey(sess.Secret), ssid: sess.Resp.Stamp.SSID,
		heartbeat: heartbeat, reply: reply, dial: cfg.dialUDP, rtt: newRttHistogram(),
	}
	host := readHostLimits()
	first, last, known := netenv.EphemeralRange()
	granted := time.Duration(g.DurationS) * time.Second
	stopAt := sess.Created.Add(granted - min(sessionMargin, granted/5))
	addrs := []netip.Addr{sourceAddr(sources.Of(sess.Addr), sess.Addr)}
	r := newRamp(p, newPortPool(addrs, first, last, known), ceiling, rate, host.fdLimit, stopAt, c.Path.Family)
	s := r.run(ctx)
	s.host = host
	finishRampCheck(&c, udpKind, cfg, s, p.rtt, sess.Resp, sess.End())
	return c, nil
}

// udpRamp opens a socket per mapping and keeps each with echoes, one exchange
// of up to udpTries requests every heartbeat.
type udpRamp struct {
	addr      string
	key       []byte
	ssid      uint16
	heartbeat time.Duration
	reply     time.Duration
	dial      func(ctx context.Context, local netip.AddrPort, remote string) (net.Conn, error)
	rtt       *rttHistogram
	seq       atomic.Uint32
}

type udpUnit struct {
	conn     net.Conn
	answered atomic.Int64 // when the last answered request was sent, Unix nanoseconds
}

func (u *udpUnit) close() { u.conn.Close() }

func (p *udpRamp) check() string { return UDPID }

func (p *udpRamp) open(ctx context.Context, local netip.AddrPort) (unit, outcome, error) {
	var conn net.Conn
	var err error
	if p.dial != nil {
		conn, err = p.dial(ctx, local, p.addr)
	} else {
		conn, err = netx.DialUDPFrom(ctx, local, p.addr)
	}
	switch {
	case err == nil:
	case netx.IsPortTaken(err):
		return nil, portTaken, err
	case netx.IsClientResource(err):
		return nil, hostResource, err
	default:
		return nil, netOther, err
	}
	u := &udpUnit{conn: conn}
	if o, err := p.exchange(ctx, u); o != opened {
		conn.Close()
		return nil, o, err
	}
	return u, opened, nil
}

// exchange sends up to udpTries echo requests, each waiting p.reply, and says
// how it ended: opened when one was answered.
func (p *udpRamp) exchange(ctx context.Context, u *udpUnit) (outcome, error) {
	for range udpTries {
		answered, err := p.echo(ctx, u)
		switch {
		case answered:
			return opened, nil
		case ctx.Err() != nil:
			return netOther, ctx.Err()
		case err == nil:
		case netx.IsUnreachable(err), netx.IsRefused(err):
			return netUnreachable, err
		default:
			return netOther, err
		}
	}
	return netTimeout, nil
}

// echo sends one request and waits p.reply for its answer; no answer in time
// is false with no error.
func (p *udpRamp) echo(ctx context.Context, u *udpUnit) (bool, error) {
	seq := p.seq.Add(1)
	req := protocol.Hold{Kind: protocol.HoldEchoRequest, SSID: p.ssid, Seq: seq}.Marshal(p.key)
	sent := time.Now()
	u.conn.SetDeadline(sent.Add(p.reply))
	stop := context.AfterFunc(ctx, func() { u.conn.SetDeadline(time.Now()) }) // after, or it is overwritten
	defer stop()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	start := clock.Now()
	if _, err := u.conn.Write(req[:]); err != nil {
		return false, err
	}
	var b [protocol.HoldLen + 1]byte
	for {
		n, err := u.conn.Read(b[:])
		if err != nil {
			if isTimeout(err) && ctx.Err() == nil {
				return false, nil
			}
			return false, err
		}
		r, err := protocol.ParseHold(b[:n], p.key)
		if err != nil || r.Kind != protocol.HoldEchoReply || r.SSID != p.ssid || r.Seq != seq {
			continue // a late answer to an earlier try, or a stranger's datagram
		}
		p.rtt.Record(clock.Since(start))
		u.answered.Store(sent.UnixNano())
		return true, nil
	}
}

// keep runs an exchange every heartbeat until one goes unanswered or ctx ends.
func (p *udpRamp) keep(ctx context.Context, un unit) {
	u := un.(*udpUnit)
	next := time.NewTimer(p.heartbeat)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-next.C:
		}
		if o, _ := p.exchange(ctx, u); o != opened {
			return
		}
		next.Reset(p.heartbeat)
	}
}

// confirmWait covers an exchange under way at the round's start, a heartbeat
// and a whole exchange after it: a mapping still held then was answered since.
func (p *udpRamp) confirmWait() time.Duration { return p.heartbeat + 2*udpTries*p.reply }

func (p *udpRamp) answeredSince(un unit, t time.Time) bool {
	return un.(*udpUnit).answered.Load() >= t.UnixNano()
}
