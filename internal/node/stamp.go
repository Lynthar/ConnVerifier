package node

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// stampState holds one session's STAMP or echo key, rate and counters. STAMP uses
// received as its reflector sequence to distinguish forward and return loss (RFC 8762 §4).
// Only the reflector goroutine touches from and rate.
type stampState struct {
	ssid uint16
	key  []byte
	from netip.AddrPort // latched on the first authenticated packet
	rate bucket

	received, overRate, otherAddr atomic.Uint64
}

func newStampState(ssid uint16, key []byte, rate int, now time.Time) *stampState {
	return &stampState{ssid: ssid, key: key, rate: newBucket(float64(rate), float64(rate), now)}
}

func (st *stampState) counts() *protocol.StampCounts {
	return &protocol.StampCounts{Received: st.received.Load(), OverRate: st.overRate.Load(), OtherAddr: st.otherAddr.Load()}
}

// freeSSID picks a non-zero identifier no live session holds (RFC 8972 §3 forbids
// reuse across sessions). The caller holds s.mu; sessions are capped far below 2^16.
func (s *store) freeSSID() uint16 {
	for {
		var b [2]byte
		rand.Read(b[:])
		if id := binary.BigEndian.Uint16(b[:]); id != 0 && s.bySSID[id] == nil {
			return id
		}
	}
}

// stampSession returns the live session whose reflector holds ssid.
func (s *store) stampSession(ssid uint16, now time.Time) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.bySSID[ssid]
	if s.closing || sess == nil || !now.Before(sess.expires) {
		return nil
	}
	return sess
}

// reflect serves STAMP and HOLD until pc closes. STAMP requires a live SSID, valid MAC,
// the session's source address and its granted rate. Each HOLD reply or probe goes
// only to the source of an authenticated request. Both protocols reply at request size.
func (s *server) reflect(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, protocol.NATMaxSize+1) // one spare byte exposes oversized packets
	for {
		n, from, frag, err := netx.ReadFrag(pc, buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.noteTooBigs(pc) // Linux fails a read once for each ICMP error kept
			continue          // e.g. Windows reports an ICMP port unreachable here
		}
		if s.natDatagram(ctx, protocol.NATViaMain, pc, from, buf[:n], frag) {
			continue
		}
		received := time.Now()
		if ssid, ok := protocol.HoldSSID(buf[:n]); ok {
			if sess := s.store.stampSession(ssid, received); sess != nil {
				switch sess.check {
				case protocol.CheckStability:
					s.store.handleHold(ctx, sess, pc, from, buf[:n], received)
				case protocol.CheckUDPCapacity:
					sess.handleEcho(pc, from, buf[:n], received)
				}
			}
			continue
		}
		ssid, ok := protocol.StampSSID(buf[:n])
		if !ok {
			continue
		}
		sess := s.store.stampSession(ssid, received)
		if sess == nil || sess.check == protocol.CheckUDPCapacity {
			continue
		}
		st := sess.stamp
		p, err := protocol.ParseStampSender(buf[:n], st.key)
		if err != nil {
			continue
		}
		addr := udpAddrPort(from)
		switch {
		case !st.from.IsValid():
			st.from = addr
		case st.from != addr:
			st.otherAddr.Add(1)
			continue
		}
		if !st.rate.allow(received) {
			st.overRate.Add(1)
			continue
		}
		seq := st.received.Add(1) - 1
		reply := protocol.StampReflector{
			Seq: uint32(seq), SSID: ssid, Received: protocol.NTPTime(received),
			SenderSeq: p.Seq, SenderTime: p.Timestamp, Timestamp: protocol.NTPTime(time.Now()),
		}.Marshal(st.key)
		pc.WriteTo(reply[:], from)
	}
}

func (sess *session) handleEcho(pc net.PacketConn, from net.Addr, b []byte, received time.Time) {
	st := sess.stamp
	p, err := protocol.ParseHold(b, st.key)
	if err != nil || p.Kind != protocol.HoldEchoRequest {
		return
	}
	addr := udpAddrPort(from)
	if addr.Addr() != sess.ip {
		st.otherAddr.Add(1)
		return
	}
	if !st.rate.allow(received) {
		st.overRate.Add(1)
		return
	}
	p.Kind, p.Addr = protocol.HoldEchoReply, addr
	reply := p.Marshal(st.key)
	if _, err := pc.WriteTo(reply[:], from); err == nil {
		st.received.Add(1)
	}
}

func udpAddrPort(a net.Addr) netip.AddrPort {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}
