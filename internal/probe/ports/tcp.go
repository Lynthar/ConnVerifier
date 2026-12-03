package ports

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	tcpDialTimeout = 3 * time.Second // the first SYN retransmission
	resetMargin    = 500 * time.Millisecond
	tcpStateOpen   = 10 * time.Second
	tcpStateSYN    = 120 * time.Second
)

// dialWait is how long a connect may take, on this system, before its port counts
// as not answering, given the round trip to the node.
func dialWait(roundTrip time.Duration) time.Duration {
	return dialWaitFor(roundTrip, resetResends, resetGap)
}

// dialWaitFor is dialWait on a system that answers a reset to its SYN by sending
// the SYN again, resends times, each gap after the reset before it. It reports the
// refusal at the last reset; cut short, a refused port reads as one not answering.
func dialWaitFor(roundTrip time.Duration, resends int, gap time.Duration) time.Duration {
	if resends == 0 {
		return tcpDialTimeout
	}
	return max(tcpDialTimeout, time.Duration(resends)*(gap+roundTrip)+roundTrip+resetMargin)
}

// dialFunc dials remote over TCP from local; a zero local port lets the system
// pick one.
type dialFunc func(ctx context.Context, local netip.AddrPort, remote string, timeout time.Duration) (net.Conn, error)

func netxDial(ctx context.Context, local netip.AddrPort, remote string, timeout time.Duration) (net.Conn, error) {
	return netx.DialFrom(ctx, local, remote, timeout)
}

// pool is the fixed local ports probes leave from, so that a NAT that maps each
// local port once keeps few external ports for this host. A slot's port is the one
// the system gave its first connection, forgotten when another socket takes it.
type pool struct {
	mu      sync.Mutex
	addr    netip.Addr // the local address every probe leaves from
	ports   []uint16
	finding []bool // the connection that gives the slot its port is out
	next    int    // the slot the search for a known port last stopped at
	off     bool   // ports cannot be shared here: every dial takes a fresh port
}

func newPool(addr netip.Addr, slots int) *pool {
	return &pool{addr: addr, ports: make([]uint16, slots), finding: make([]bool, slots)}
}

// local is where a probe on slot leaves from and the slot whose port that is; port
// zero lets the system pick, and found takes the outcome. While that connection is
// out another slot's port serves: a second one would cost a NAT an external port.
func (p *pool) local(slot int) (netip.AddrPort, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.off:
		return netip.AddrPortFrom(p.addr, 0), slot
	case p.ports[slot] != 0:
		return netip.AddrPortFrom(p.addr, p.ports[slot]), slot
	case p.finding[slot]:
		for range p.ports {
			p.next = (p.next + 1) % len(p.ports)
			if p.ports[p.next] != 0 {
				return netip.AddrPortFrom(p.addr, p.ports[p.next]), p.next
			}
		}
	}
	p.finding[slot] = true
	return netip.AddrPortFrom(p.addr, 0), slot
}

// found ends a connection sent from port zero on slot: local is the address it
// got, nil when it failed and the slot's next connection finds the port.
func (p *pool) found(slot int, local net.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finding[slot] = false
	if local == nil || p.ports[slot] != 0 {
		return
	}
	if ap, err := netip.ParseAddrPort(local.String()); err == nil {
		p.ports[slot] = ap.Port()
	}
}

func (p *pool) forget(slot int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ports[slot] = 0
}

func (p *pool) disable() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.off = true
}

// shared reports whether probes left from the pool's fixed ports.
func (p *pool) shared() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.off
}

type tcpProber struct {
	node      netip.Addr
	id        [16]byte
	key       []byte
	pool      *pool
	dial      dialFunc
	dialWait  time.Duration
	replyWait time.Duration
}

func (t *tcpProber) lifetime(c class) time.Duration {
	switch c {
	case noAnswer:
		return tcpStateSYN
	case refused, untried:
		return 0 // a reset to a SYN ends the router's state at once
	}
	return tcpStateOpen
}

func (t *tcpProber) maxLifetime() time.Duration { return tcpStateSYN }
func (t *tcpProber) lateOpen() []uint16         { return nil }

// try connects to port, sends a probe and reads the reply, then resets the
// connection so neither end nor a NAT keeps it longer than a reset allows.
func (t *tcpProber) try(ctx context.Context, port uint16, slot int) attempt {
	remote := net.JoinHostPort(t.node.String(), strconv.Itoa(int(port)))
	local, slot := t.pool.local(slot)
	conn, err := t.dial(ctx, local, remote, t.dialWait)
	if local.Port() == 0 {
		var got net.Addr
		if err == nil {
			got = conn.LocalAddr()
		}
		t.pool.found(slot, got)
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return attempt{again: true}
	case netx.IsPortTaken(err):
		t.pool.forget(slot)
		return attempt{again: true}
	case errors.Is(err, errors.ErrUnsupported):
		t.pool.disable()
		return attempt{again: true}
	default:
		return dialFailed(err)
	}
	defer closeReset(conn)
	var nonce [16]byte
	rand.Read(nonce[:])
	p := protocol.PortProbe{Port: port, SessionID: t.id, Nonce: nonce}.Marshal(t.key)
	conn.SetDeadline(time.Now().Add(t.replyWait))
	if netx.WriteFull(conn, p[:]) != nil {
		return attempt{class: intercepted}
	}
	var b [protocol.PortProbeLen]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return attempt{class: intercepted}
	}
	r, err := protocol.ParsePortReply(b[:], t.key)
	switch {
	case err != nil || r.Nonce != nonce:
		return attempt{class: intercepted}
	case r.Type == protocol.PortTypeOverRate:
		return attempt{class: open, again: true}
	case r.Port != port:
		return attempt{class: rewritten, otherSrc: !r.SameAddr}
	}
	return attempt{class: open, otherSrc: !r.SameAddr}
}

// dialFailed sorts a failed connect: a reset is a refusal, silence or an ICMP
// unreachable is no answer, anything else happened on this host.
func dialFailed(err error) attempt {
	var ne net.Error
	switch {
	case netx.IsRefused(err):
		return attempt{class: refused}
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return attempt{class: noAnswer}
	case netx.IsUnreachable(err):
		return attempt{class: noAnswer}
	}
	return attempt{local: err}
}

func closeReset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetLinger(0)
	}
	c.Close()
}
