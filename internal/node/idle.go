package node

import (
	"cmp"
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

type idleState struct {
	tcp []*protocol.TCPIdle     // guarded by store.mu, together with connection replacement
	udp map[uint32]*holdMapping // membership guarded by store.mu
	key []byte
}

type holdMapping struct {
	mu      sync.Mutex // serializes sends with refresh and cancellation
	timer   *time.Timer
	stopped bool
	result  atomic.Pointer[holdResult] // a complete record, readable during a socket write
}

type holdResult struct {
	protocol.UDPIdle
	attempts int // a failed write uses one of the three attempts too
}

func (sess *session) allowsIdle(interval, wait time.Duration) bool {
	return interval >= time.Second && interval+wait <= time.Duration(sess.granted.IdleTimeoutS)*time.Second
}

func (s *store) beginIdle(sess *session, c *dataConn, f protocol.Frame, interval time.Duration) protocol.Reason {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, member := sess.conns[c]; !member {
		return protocol.ReasonReplaced
	}
	if !sess.allowsIdle(interval, probeAckWait) || len(sess.idle.tcp) >= protocol.MaxIdleTCP {
		return protocol.ReasonQuota
	}
	c.idle = &protocol.TCPIdle{Seq: f.Seq, IdleMs: f.IdleTimeoutMs, Outcome: protocol.IdlePending}
	sess.idle.tcp = append(sess.idle.tcp, c.idle)
	return 0
}

func (s *store) idleResponse(st *idleState, client string) protocol.IdleResponse {
	s.mu.Lock()
	resp := protocol.IdleResponse{Client: client, TCP: make([]protocol.TCPIdle, 0, len(st.tcp))}
	for _, p := range st.tcp {
		resp.TCP = append(resp.TCP, *p)
	}
	resp.UDP = make([]protocol.UDPIdle, 0, len(st.udp))
	for _, m := range st.udp {
		if r := m.result.Load(); r != nil {
			resp.UDP = append(resp.UDP, r.UDPIdle)
		}
	}
	s.mu.Unlock()
	slices.SortFunc(resp.TCP, func(a, b protocol.TCPIdle) int { return cmp.Compare(a.Seq, b.Seq) })
	slices.SortFunc(resp.UDP, func(a, b protocol.UDPIdle) int { return cmp.Compare(a.Seq, b.Seq) })
	return resp
}

func (s *store) holdMapping(sess *session, seq uint32) *holdMapping {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.sessions[sess.id] != sess {
		return nil
	}
	holds := sess.idle.udp
	if m := holds[seq]; m != nil {
		return m
	}
	if len(holds) >= protocol.MaxIdleUDP {
		return nil
	}
	m := &holdMapping{}
	holds[seq] = m
	return m
}

func (s *store) handleHold(ctx context.Context, sess *session, pc net.PacketConn, from net.Addr, b []byte, received time.Time) {
	st := sess.idle
	p, err := protocol.ParseHold(b, st.key)
	if err != nil || p.Kind != protocol.HoldRequest {
		return
	}
	interval := time.Duration(p.IdleMs) * time.Millisecond
	if !sess.allowsIdle(interval, 10*time.Second) {
		return
	}
	m := s.holdMapping(sess, p.Seq)
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped || ctx.Err() != nil || !time.Now().Before(sess.expires) {
		return
	}
	r := holdResult{UDPIdle: protocol.UDPIdle{Seq: p.Seq}}
	if prev := m.result.Load(); prev != nil {
		r = *prev
	}
	if r.Requests >= protocol.MaxHoldRequests {
		return
	}
	r.Requests++
	r.IdleMs = p.IdleMs
	m.result.Store(&r)
	if m.timer != nil {
		m.timer.Stop()
	}
	p.Kind, p.Addr = protocol.HoldAck, udpAddrPort(from)
	ack := p.Marshal(st.key)
	pc.WriteTo(ack[:], from)
	if r.attempts == protocol.HoldProbes {
		return
	}

	p.Kind = protocol.HoldProbe
	probe := p.Marshal(st.key)
	var send func()
	send = func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		next := *m.result.Load()
		if m.stopped || next.Requests != r.Requests || ctx.Err() != nil || !time.Now().Before(sess.expires) {
			return
		}
		next.attempts++
		if _, err := pc.WriteTo(probe[:], from); err == nil {
			next.LastSentMs = time.Now().UnixMilli()
			if next.ProbesSent == 0 {
				next.FirstSentMs = next.LastSentMs
			}
			next.ProbesSent++
		}
		m.result.Store(&next)
		if next.attempts < protocol.HoldProbes {
			m.timer = time.AfterFunc(time.Second, send)
		}
	}
	m.timer = time.AfterFunc(time.Until(received.Add(interval)), send)
}

// After removal from the store, no request can add another mapping.
func (st *idleState) stopHolds() {
	for _, m := range st.udp {
		m.mu.Lock()
		m.stopped = true
		if m.timer != nil {
			m.timer.Stop()
		}
		m.mu.Unlock()
	}
}
