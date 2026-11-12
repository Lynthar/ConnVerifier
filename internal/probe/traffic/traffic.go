// Package traffic tells other traffic on this host from a check's own: the counters
// of the interface the check leaves by, less what its sockets put on the link — counted,
// or bounded from above, so other traffic is understated, never invented.
package traffic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
)

// Limit is the share of a check's own traffic in a direction above which other
// traffic on this host in that direction is reported as possibly holding it.
const Limit = 0.10

// Bytes is traffic in each direction, in bytes on the link.
type Bytes struct{ Received, Sent uint64 }

// Per-packet headers on the link: Ethernet, then IPv4 or IPv6. A TCP segment with
// payload carries the timestamp option; one without may carry SACK blocks, so it
// is given the most options a header holds.
const (
	ethernet  = 14
	udpHeader = 8
	tcpHeader = 20
	dataOpts  = 12
	ctrlOpts  = 40
	quicMax   = 1452 // quic-go's largest UDP payload
	minMSS    = 536  // assumed when the kernel gave none: more segments, more headers
	noPayload = 4    // SYN, FIN and their acknowledgements each way, where the kernel does not count them
)

// Tally counts the traffic of a check's sockets: TCP from the kernel's counters
// (read at each Snapshot and once more when a connection closes), QUIC from quic-go's,
// connected UDP as it passes. A counter that cannot be read spoils every later Snapshot.
type Tally struct {
	ip  uint64 // IP header length
	tcp func(net.Conn) (netx.TCPCount, bool)

	mu     sync.Mutex
	conns  map[*tcpConn]struct{}
	quics  map[*quic.Conn]struct{}
	udps   []*udpConn
	closed Bytes // connections already gone
	mss    int   // the largest any TCP connection reported
	broken bool
}

// NewTally returns a Tally for traffic of family "ipv4" or "ipv6". Any other family,
// "" for a host name included, gets IPv6's longer header: counted short, the gap
// would be reported as other traffic.
func NewTally(family string) *Tally {
	t := &Tally{ip: 40, tcp: netx.TCPCounts, conns: make(map[*tcpConn]struct{}), quics: make(map[*quic.Conn]struct{})}
	if family == "ipv4" {
		t.ip = 20
	}
	return t
}

// Dial wraps dial so every TCP connection it opens is counted. A connection must
// be closed through what Dial returns: its last counts are read just before.
func (t *Tally) Dial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := &tcpConn{Conn: c, t: t}
		t.mu.Lock()
		t.conns[tc] = struct{}{}
		t.mu.Unlock()
		return tc, nil
	}
}

// UDP counts what c, a connected UDP socket, sends and receives.
func (t *Tally) UDP(c net.Conn) net.Conn {
	u := &udpConn{Conn: c, header: ethernet + t.ip + udpHeader}
	t.mu.Lock()
	t.udps = append(t.udps, u)
	t.mu.Unlock()
	return u
}

// QUIC counts c from now until it closes.
func (t *Tally) QUIC(c *quic.Conn) {
	t.mu.Lock()
	t.quics[c] = struct{}{}
	t.mu.Unlock()
	context.AfterFunc(c.Context(), func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if _, ok := t.quics[c]; ok {
			delete(t.quics, c)
			t.closed = t.closed.add(t.quicWire(c.ConnectionStats()))
		}
	})
}

// Snapshot is what the check's sockets have moved so far; ok is false once any
// counter could not be read.
func (t *Tally) Snapshot() (Bytes, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sum := t.closed
	for c := range t.conns {
		n, ok := t.tcp(c.Conn)
		if !ok {
			t.broken = true
			continue
		}
		sum = sum.add(t.tcpWire(n))
	}
	for c := range t.quics {
		sum = sum.add(t.quicWire(c.ConnectionStats()))
	}
	for _, u := range t.udps {
		sum = sum.add(Bytes{Received: u.rx.Load(), Sent: u.tx.Load()})
	}
	return sum, !t.broken
}

// Resent bounds from above the bytes on the link of packets the far end reported
// sending again, by TCP or by QUIC: each counted at the largest size it can have.
// The interface counted a packet lost after it, and then its retransmission.
func (t *Tally) Resent(packets uint64, quic bool) uint64 {
	if quic {
		return packets * (quicMax + ethernet + t.ip + udpHeader)
	}
	t.mu.Lock()
	mss := uint64(max(t.mss, minMSS))
	t.mu.Unlock()
	return packets * (mss + ethernet + t.ip + tcpHeader + dataOpts)
}

func (t *Tally) retire(c *tcpConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.conns[c]; !ok {
		return
	}
	delete(t.conns, c)
	n, ok := t.tcp(c.Conn)
	if !ok {
		t.broken = true
		return
	}
	t.closed = t.closed.add(t.tcpWire(n))
}

// tcpWire is a connection's traffic on the link, a header per segment and at least
// payload ÷ MSS segments. Where the kernel counts only segments with payload, each one
// received is taken to have been acknowledged on its own, more than TCP sends. Holds t.mu.
func (t *Tally) tcpWire(n netx.TCPCount) Bytes {
	t.mss = max(t.mss, n.MSS)
	mss := uint64(max(n.MSS, minMSS))
	txData := max(n.SentData, (n.SentBytes+mss-1)/mss)
	rxData := max(n.ReceivedData, (n.ReceivedBytes+mss-1)/mss)
	txCtrl, rxCtrl := n.SentCtrl, n.ReceivedCtrl
	if !n.CtrlKnown {
		txCtrl, rxCtrl = rxData+noPayload, txData+noPayload
	}
	data := ethernet + t.ip + tcpHeader + dataOpts
	ctrl := ethernet + t.ip + tcpHeader + ctrlOpts
	return Bytes{
		Received: n.ReceivedBytes + rxData*data + rxCtrl*ctrl,
		Sent:     n.SentBytes + txData*data + txCtrl*ctrl,
	}
}

// quicWire is a QUIC connection's traffic on the link. Packets sharing a datagram
// are each given its headers.
func (t *Tally) quicWire(s quic.ConnectionStats) Bytes {
	h := ethernet + t.ip + udpHeader
	return Bytes{Received: s.BytesReceived + s.PacketsReceived*h, Sent: s.BytesSent + s.PacketsSent*h}
}

func (b Bytes) add(o Bytes) Bytes {
	return Bytes{Received: b.Received + o.Received, Sent: b.Sent + o.Sent}
}

// tcpConn is a counted TCP connection. It passes its socket on to SyscallConn, so
// socket options and counters still reach it.
type tcpConn struct {
	net.Conn
	t *Tally
}

func (c *tcpConn) Close() error {
	c.t.retire(c)
	return c.Conn.Close()
}

func (c *tcpConn) SyscallConn() (syscall.RawConn, error) {
	sc, ok := c.Conn.(syscall.Conn)
	if !ok {
		return nil, syscall.EINVAL
	}
	return sc.SyscallConn()
}

// udpConn counts each datagram of a connected UDP socket with its headers.
type udpConn struct {
	net.Conn
	header uint64
	rx, tx atomic.Uint64
}

func (c *udpConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.rx.Add(uint64(n) + c.header)
	}
	return n, err
}

func (c *udpConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.tx.Add(uint64(n) + c.header)
	}
	return n, err
}

// Sample is the interface's counters and the check's own traffic at one moment.
type Sample struct {
	At   time.Time
	Link netenv.LinkCounts
	Own  Bytes
	OK   bool // both were read
}

// Reader reads the counters of the interface a check's traffic leaves by.
type Reader func() (netenv.LinkCounts, bool)

// LinkTo returns the Reader for the interface the kernel routes traffic to hostPort
// by, or nil when there is none to read: no interface, no counters, or loopback — the
// node then runs on this host, and the counters hold its traffic too.
func LinkTo(ctx context.Context, hostPort string) Reader {
	r, err := netenv.RouteTo(ctx, hostPort)
	if err != nil || r.Interface == "" {
		return nil
	}
	if ifi, err := net.InterfaceByName(r.Interface); err != nil || ifi.Flags&net.FlagLoopback != 0 {
		return nil
	}
	if _, ok := netenv.Link(r.Interface); !ok {
		return nil
	}
	return func() (netenv.LinkCounts, bool) { return netenv.Link(r.Interface) }
}

// Take reads link and t together; a nil link or t makes the Sample unknown.
func Take(link Reader, t *Tally) Sample {
	if link == nil || t == nil {
		return Sample{At: time.Now()}
	}
	l, ok1 := link()
	own, ok2 := t.Snapshot()
	return Sample{At: time.Now(), Link: l, Own: own, OK: ok1 && ok2}
}

// Window is what crossed the interface between two Samples: the check's own, with
// resent added to what it received (Tally.Resent), and the rest. ok is false unless
// both Samples are whole and every counter went forward.
func Window(a, b Sample, resent uint64) (other, own Bytes, secs float64, ok bool) {
	if !a.OK || !b.OK || b.Link.Received < a.Link.Received || b.Link.Sent < a.Link.Sent ||
		b.Own.Received < a.Own.Received || b.Own.Sent < a.Own.Sent || !b.At.After(a.At) {
		return Bytes{}, Bytes{}, 0, false
	}
	own = Bytes{Received: b.Own.Received - a.Own.Received + resent, Sent: b.Own.Sent - a.Own.Sent}
	link := Bytes{Received: b.Link.Received - a.Link.Received, Sent: b.Link.Sent - a.Link.Sent}
	other = Bytes{Received: link.Received - min(link.Received, own.Received), Sent: link.Sent - min(link.Sent, own.Sent)}
	return other, own, b.At.Sub(a.At).Seconds(), true
}
