package ports

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// udpState is how long a router keeps state for one datagram and its answer:
// OpenWrt's 60 s, twice Linux's default.
const udpState = 60 * time.Second

// udpProber sends each probe from one of its sockets and reads every reply on
// them. A reply counts for the port it was sent to however late it comes.
type udpProber struct {
	node    netip.Addr
	control uint16
	id      [16]byte
	key     []byte
	socks   []net.PacketConn
	wait    time.Duration
	foreign atomic.Uint64 // datagrams from other addresses

	mu      sync.Mutex
	sentTo  map[[16]byte]uint16     // every probe's port, by nonce
	waiting map[[16]byte]chan class // probes whose attempt has not given up
	late    []uint16
	garbage portSet // ports from which the node's address sent something that did not verify
}

func newUDPProber(node netip.Addr, control uint16, id [16]byte, key []byte, socks []net.PacketConn) *udpProber {
	u := &udpProber{node: node, control: control, id: id, key: key, socks: socks, wait: time.Second,
		sentTo: make(map[[16]byte]uint16), waiting: make(map[[16]byte]chan class)}
	return u
}

// read handles what arrives on one socket until it is closed.
func (u *udpProber) read(pc net.PacketConn) {
	buf := make([]byte, protocol.PortProbeLen+1)
	for {
		n, a, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		from, err := netip.ParseAddrPort(a.String())
		if err != nil || from.Addr().Unmap() != u.node {
			u.foreign.Add(1)
			continue
		}
		r, err := protocol.ParsePortReply(buf[:n], u.key)
		u.mu.Lock()
		port, known := u.sentTo[r.Nonce]
		switch {
		case err != nil || !known:
			u.garbage.add(from.Port())
		default:
			c := open
			if from.Port() != port || r.Port != port {
				c = rewritten
			}
			if ch := u.waiting[r.Nonce]; ch != nil {
				ch <- c
				delete(u.waiting, r.Nonce)
			} else if c == open && port != u.control {
				u.late = append(u.late, port)
			}
		}
		u.mu.Unlock()
	}
}

func (u *udpProber) try(ctx context.Context, port uint16, slot int) attempt {
	var nonce [16]byte
	rand.Read(nonce[:])
	done := make(chan class, 1)
	u.mu.Lock()
	u.sentTo[nonce] = port
	u.waiting[nonce] = done
	u.mu.Unlock()
	p := protocol.PortProbe{Port: port, SessionID: u.id, Nonce: nonce}.Marshal(u.key)
	_, err := u.socks[slot%len(u.socks)].WriteTo(p[:], net.UDPAddrFromAddrPort(netip.AddrPortFrom(u.node, port)))
	if err != nil {
		u.forget(nonce)
		return attempt{local: err}
	}
	t := time.NewTimer(u.wait)
	defer t.Stop()
	select {
	case c := <-done:
		return attempt{class: c}
	case <-ctx.Done():
		u.forget(nonce)
		return attempt{again: true}
	case <-t.C:
	}
	u.forget(nonce)
	select {
	case c := <-done: // came as the timer fired
		return attempt{class: c}
	default:
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.garbage.has(port) {
		return attempt{class: intercepted}
	}
	return attempt{class: noAnswer}
}

func (u *udpProber) forget(nonce [16]byte) {
	u.mu.Lock()
	delete(u.waiting, nonce)
	u.mu.Unlock()
}

func (u *udpProber) lifetime(c class) time.Duration {
	if c == untried {
		return 0
	}
	return udpState
}

func (u *udpProber) maxLifetime() time.Duration { return udpState }

func (u *udpProber) lateOpen() []uint16 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]uint16(nil), u.late...)
}
