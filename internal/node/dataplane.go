package node

import (
	"errors"
	"net"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// probeAckWait is how long a PROBE waits for its PROBE_ACK.
const probeAckWait = 30 * time.Second

// serveData runs one data-plane connection from its HELLO, which must arrive
// within the deadline route already set, to its close. release ends the
// connection's unauthenticated status once the HELLO has been decided.
func (s *server) serveData(conn net.Conn, release func()) {
	defer conn.Close()
	c := &dataConn{conn: conn}
	h, err := protocol.ReadHello(conn)
	release()
	if errors.Is(err, protocol.ErrUnsupported) {
		s.stats.rejectedVersion.Add(1)
		c.send(protocol.Frame{Type: protocol.TypeReject, Reason: protocol.ReasonVersion})
		return
	}
	if err != nil {
		return
	}
	reason, replaced := s.store.admit(h, c, time.Now())
	if reason != 0 {
		s.countReject(reason)
		c.send(protocol.Frame{Type: protocol.TypeReject, Reason: reason, RetryAfterS: retryAfter(reason)})
		return
	}
	defer s.store.release(h.SessionID, c)
	if replaced != nil {
		replaced.replace()
	}

	sess := s.store.liveSession(h.SessionID)
	if sess == nil {
		return // the session ended between admission and here
	}
	idle := time.Duration(sess.granted.IdleTimeoutS) * time.Second
	if c.send(protocol.Frame{Type: protocol.TypeAccept, IdleTimeoutMs: uint32(idle / time.Millisecond)}) != nil {
		return
	}
	var reader protocol.FrameReader
	for {
		f, err := c.readFrame(&reader, time.Now().Add(idle))
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				c.send(protocol.Frame{Type: protocol.TypeClose, Reason: protocol.ReasonIdleTimeout})
			}
			return
		}
		switch f.Type {
		case protocol.TypePing:
			if c.send(protocol.Frame{Type: protocol.TypePong, Seq: f.Seq}) != nil {
				return
			}
		case protocol.TypeProbeAck:
		case protocol.TypeIdle:
			if sess.idle == nil || c.idle != nil || !s.probeIdle(sess, c, &reader, f, time.Now()) {
				return
			}
		default: // a client CLOSE, or a frame only a node may send
			return
		}
	}
}

func (c *dataConn) readFrame(reader *protocol.FrameReader, deadline time.Time) (protocol.Frame, error) {
	c.conn.SetReadDeadline(deadline)
	if !c.replaced.Load() { // after the deadline: replace may have just reset it
		f, err := reader.Next(c.conn)
		c.heard.Store(time.Now().UnixNano())
		if !c.replaced.Load() {
			return f, err
		}
	}
	c.send(protocol.Frame{Type: protocol.TypeClose, Reason: protocol.ReasonReplaced})
	return protocol.Frame{}, net.ErrClosed
}

// probeIdle keeps the connection quiet until a whole frame arrives or its probe
// is due. Only a matching acknowledgement returns it to the ordinary read loop.
func (s *server) probeIdle(sess *session, c *dataConn, reader *protocol.FrameReader, f protocol.Frame, received time.Time) bool {
	interval := time.Duration(f.IdleTimeoutMs) * time.Millisecond
	reason := s.store.beginIdle(sess, c, f, interval)
	if reason != 0 {
		c.send(protocol.Frame{Type: protocol.TypeClose, Reason: reason})
		return false
	}
	outcome := protocol.IdleClosed
	defer func() {
		s.store.mu.Lock()
		c.idle.Outcome = outcome
		s.store.mu.Unlock()
	}()

	deadline := received.Add(interval)
	sent := false
	for {
		frame, err := c.readFrame(reader, deadline)
		if err != nil {
			var ne net.Error
			timeout := errors.As(err, &ne) && ne.Timeout()
			if sent {
				if timeout {
					outcome = protocol.IdleSilent
				} else if netx.IsReset(err) {
					outcome = protocol.IdleReset
				}
				return false
			}
			if !timeout {
				return false
			}
			if err := c.send(protocol.Frame{Type: protocol.TypeProbe, Seq: f.Seq}); err != nil {
				if netx.IsReset(err) {
					outcome = protocol.IdleReset
				}
				return false
			}
			at := time.Now()
			s.store.mu.Lock()
			c.idle.ProbeSentMs = at.UnixMilli()
			s.store.mu.Unlock()
			sent = true
			deadline = at.Add(probeAckWait)
			continue
		}
		if !sent {
			deadline = time.Now().Add(interval)
		}
		switch frame.Type {
		case protocol.TypeProbeAck:
			if sent && frame.Seq == f.Seq {
				outcome = protocol.IdleAcked
				return true
			}
		case protocol.TypePing:
			if c.send(protocol.Frame{Type: protocol.TypePong, Seq: frame.Seq}) != nil {
				return false
			}
		default:
			return false
		}
	}
}

func (s *server) countReject(r protocol.Reason) {
	switch r {
	case protocol.ReasonBusy:
		s.stats.rejectedBusy.Add(1)
	case protocol.ReasonQuota:
		s.stats.rejectedQuota.Add(1)
	case protocol.ReasonShuttingDown: // the node's doing, not a refusal of the client
	default:
		s.stats.rejectedAuth.Add(1)
	}
}

// retryAfter is a hint: capacity frees up when other connections end, a dial-rate
// refusal clears within a second, and an auth failure will not clear by waiting.
func retryAfter(r protocol.Reason) uint16 {
	switch r {
	case protocol.ReasonBusy:
		return 30
	case protocol.ReasonQuota:
		return 1
	}
	return 0
}
