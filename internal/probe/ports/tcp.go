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
	tcpDialTimeout = 3 * time.Second // the first SYN retransmission, and Windows' wait after a reset
	tcpStateOpen   = 10 * time.Second
	tcpStateSYN    = 120 * time.Second
)

// dialFunc dials remote over TCP from local; a zero local port lets the system
// pick one.
type dialFunc func(ctx context.Context, local netip.AddrPort, remote string, timeout time.Duration) (net.Conn, error)

func netxDial(ctx context.Context, local netip.AddrPort, remote string, timeout time.Duration) (net.Conn, error) {
	return netx.DialFrom(ctx, local, remote, timeout)
}

// pool is the fixed local ports probes leave from, so that a NAT that maps each
// local port once keeps few external ports for this host. A slot's port is
// learned from its first dial and forgotten when another socket takes it.
type pool struct {
	mu    sync.Mutex
	any   netip.Addr // the unspecified address of the node's family
	ports []uint16
	off   bool // ports cannot be shared here: every dial takes a fresh port
}

func newPool(node netip.Addr, slots int) *pool {
	p := &pool{any: netip.IPv4Unspecified(), ports: make([]uint16, slots)}
	if node.Is6() {
		p.any = netip.IPv6Unspecified()
	}
	return p
}

func (p *pool) local(slot int) netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.off {
		return netip.AddrPortFrom(p.any, 0)
	}
	return netip.AddrPortFrom(p.any, p.ports[slot])
}

func (p *pool) learn(slot int, local net.Addr) {
	ap, err := netip.ParseAddrPort(local.String())
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ports[slot] == 0 {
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
	local := t.pool.local(slot)
	conn, err := t.dial(ctx, local, remote, tcpDialTimeout)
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
	if local.Port() == 0 {
		t.pool.learn(slot, conn.LocalAddr())
	}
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
