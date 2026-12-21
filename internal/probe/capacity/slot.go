package capacity

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log"
	mrand "math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// pool is everything the slots share for one run against one granted session.
type pool struct {
	cfg       Config
	addr      string
	sessionID [16]byte
	secret    []byte
	target    int
	rate      int
	dial      nodeclient.DialFunc
	limiter   *RateLimiter
	dialLog   *dialLogger
	stats     *Stats
	wg        sync.WaitGroup // slot goroutines
}

type Slot struct {
	id      int
	backoff time.Duration
}

// RetryDelay advances this slot's backoff and applies jitter and the node's
// retry floor. A zero Slot uses the capacity defaults.
func (s *Slot) RetryDelay(survived bool, floor time.Duration) time.Duration {
	return s.retryDelay(survived, defaultMinBackoff, defaultMaxBackoff, floor)
}

func (s *Slot) retryDelay(survived bool, minimum, maximum, floor time.Duration) time.Duration {
	if survived {
		s.backoff = minimum
	} else {
		s.backoff = increaseBackoff(cmp.Or(s.backoff, minimum), maximum)
	}
	return max(floor, jitter(s.backoff))
}

// errBadAck marks a heartbeat reply that did not echo the sequence number sent.
var errBadAck = errors.New("heartbeat reply does not match")

// nodeClosedError is a CLOSE frame from the node: the node ended the connection
// and said why, so it is not a network drop.
type nodeClosedError struct{ reason protocol.Reason }

func (e *nodeClosedError) Error() string { return "node closed the connection: " + e.reason.String() }

// rejectError is a REJECT frame: the node refused to admit the connection.
type rejectError struct {
	reason     protocol.Reason
	retryAfter time.Duration
}

func (e *rejectError) Error() string { return "node rejected the connection: " + e.reason.String() }

// hostLimits are the tool host's own bounds on connection count; a zero field
// means the platform could not report it.
type hostLimits struct {
	fdLimit        uint64
	flowLimit      uint64
	ephemeralPorts int
}

func readHostLimits() hostLimits {
	var h hostLimits
	if n, ok := netenv.FDLimit(); ok {
		h.fdLimit = n
	}
	if n, ok := netenv.FlowLimit(); ok {
		h.flowLimit = n
	}
	if first, last, ok := netenv.EphemeralRange(); ok {
		h.ephemeralPorts = last - first + 1
	}
	return h
}

// run holds the slot pool until ctx ends and returns the final counters once
// every slot goroutine has returned.
func (p *pool) run(ctx context.Context) finalStats {
	p.limiter = newRateLimiter(ctx, p.rate)
	p.dialLog = newDialLogger()
	final := make(chan finalStats, 1)
	go reportStats(ctx, p.target, p.stats, final)

	readySlots := make(chan *Slot, p.target)
	for i := range p.target {
		readySlots <- &Slot{id: i + 1, backoff: p.cfg.minBackoff}
	}
	go p.connectionManager(ctx, readySlots)

	f := <-final
	p.wg.Wait()
	return f
}

func (p *pool) connectionManager(ctx context.Context, readySlots chan *Slot) {
	for {
		select {
		case <-ctx.Done():
			return
		case slot := <-readySlots:
			if !p.limiter.Wait(ctx) {
				return
			}
			p.wg.Add(1)
			go p.runSlot(ctx, slot, readySlots)
		}
	}
}

func (p *pool) runSlot(ctx context.Context, slot *Slot, readySlots chan *Slot) {
	defer p.wg.Done()
	conn, err := p.openConn(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		var floor time.Duration
		var rej *rejectError
		if errors.As(err, &rej) {
			floor = rej.retryAfter
		}
		scheduleSlot(ctx, slot, slot.retryDelay(false, p.cfg.minBackoff, p.cfg.maxBackoff, floor), readySlots)
		return
	}

	stats := p.stats
	atomic.AddInt64(&stats.activeConnections, 1)
	start := time.Now()
	survived, err := maintain(ctx, conn, p.cfg, stats)
	atomic.AddInt64(&stats.activeConnections, -1)
	conn.Close()

	if ctx.Err() != nil {
		return
	}

	duration := time.Since(start)
	atomic.AddUint64(&stats.sessionNanos, uint64(duration))
	recordDropReason(err, stats)

	if p.cfg.logDrops {
		log.Printf("slot %d dropped after %s: %v", slot.id, duration.Round(time.Millisecond), err)
	}
	scheduleSlot(ctx, slot, slot.retryDelay(survived, p.cfg.minBackoff, p.cfg.maxBackoff, 0), readySlots)
}

func scheduleSlot(ctx context.Context, slot *Slot, delay time.Duration, readySlots chan *Slot) {
	select {
	case <-ctx.Done():
		return
	default:
	}

	if delay <= 0 {
		select {
		case readySlots <- slot:
		case <-ctx.Done():
		}
		return
	}

	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			select {
			case <-ctx.Done():
				return
			default:
			}
			select {
			case readySlots <- slot:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}()
}

// openConn dials the node and presents the session ticket. It returns the
// connection only once the node has admitted it; a REJECT, or a CLOSE before
// ACCEPT (the session ended or the node is stopping), is a *rejectError.
func (p *pool) openConn(ctx context.Context) (net.Conn, error) {
	stats := p.stats
	atomic.AddUint64(&stats.dialAttempts, 1)
	conn, fail := echo.OpenData(ctx, p.dial, p.addr, p.sessionID, p.secret, p.cfg.ioTimeout)
	switch {
	case fail == nil:
		atomic.AddUint64(&stats.connections, 1)
		p.noteFamily(conn)
		return conn, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case fail.Kind == "dial":
		atomic.AddUint64(&stats.dialErrors, 1)
		if netx.IsClientResource(fail.Err) {
			atomic.AddUint64(&stats.dialErrorsHost, 1)
		}
	case fail.Kind == "reject" || fail.Reject.Type == protocol.TypeClose:
		f := fail.Reject
		p.countReject(f.Reason)
		return nil, &rejectError{reason: f.Reason, retryAfter: time.Duration(f.RetryAfterS) * time.Second}
	default:
		atomic.AddUint64(&stats.handshakeErrors, 1)
	}
	p.noteError(fail.Err)
	return nil, fail.Err
}

func (p *pool) countReject(r protocol.Reason) {
	switch r {
	case protocol.ReasonBusy:
		atomic.AddUint64(&p.stats.rejectedBusy, 1)
	case protocol.ReasonQuota:
		atomic.AddUint64(&p.stats.rejectedQuota, 1)
	case protocol.ReasonAuth, protocol.ReasonVersion:
		atomic.AddUint64(&p.stats.rejectedAuth, 1)
	default:
		atomic.AddUint64(&p.stats.rejectedOther, 1)
	}
}

func (p *pool) noteError(err error) {
	msg := err.Error()
	p.stats.lastError.Store(&msg)
	if p.dialLog.shouldLog(msg, time.Now()) {
		log.Printf("connect failed: %v", err)
	}
}

func (p *pool) noteFamily(conn net.Conn) {
	if p.stats.family.Load() != nil {
		return
	}
	family := "ipv6"
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && addr.IP.To4() != nil {
		family = "ipv4"
	}
	p.stats.family.CompareAndSwap(nil, &family)
}

// maintain heartbeats an admitted connection until it breaks or ctx ends and reports
// whether an interval heartbeat was acked (it survived a full interval: that resets
// the backoff). Reading never pauses, so only a silent drop waits for a reply timeout.
func maintain(ctx context.Context, conn net.Conn, cfg Config, stats *Stats) (survived bool, err error) {
	return Maintain(ctx, conn, cfg.heartbeat, cfg.ioTimeout, 0, stats)
}

// Maintain heartbeats an admitted connection until it breaks or ctx ends.
// It reports whether an interval heartbeat was acknowledged. A heartbeat not
// acknowledged within timeout breaks the connection, unless grace is positive:
// then it waits that much longer and books an acknowledgement then as late.
// Pass nil for stats when only the drop reason is needed.
func Maintain(ctx context.Context, conn net.Conn, heartbeat, timeout, grace time.Duration, stats *Stats) (survived bool, err error) {
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	var (
		fr       protocol.FrameReader
		seq      uint64
		awaiting bool
		late     bool // awaiting past timeout, within grace
		initial  = true
		sentAt   time.Time
		nextBeat = time.Now()
	)
	for {
		now := time.Now()
		if !awaiting && !now.Before(nextBeat) {
			seq++
			conn.SetWriteDeadline(now.Add(timeout))
			if ctx.Err() != nil {
				return survived, ctx.Err()
			}
			sent := clock.Now()
			if err := protocol.WriteFrame(conn, protocol.Frame{Type: protocol.TypePing, Seq: seq}); err != nil {
				return survived, err
			}
			if stats != nil {
				atomic.AddUint64(&stats.heartbeatsSent, 1)
			}
			awaiting, sentAt = true, sent
		}
		deadline := nextBeat
		if awaiting {
			deadline = sentAt.Add(timeout)
			if late {
				deadline = deadline.Add(grace)
			}
		}
		conn.SetReadDeadline(deadline)
		if ctx.Err() != nil { // a cancel before this deadline would be overwritten by it
			return survived, ctx.Err()
		}
		f, err := fr.Next(conn)
		if ctx.Err() != nil {
			return survived, ctx.Err()
		}
		if err != nil {
			if isTimeout(err) && !awaiting {
				continue // the next heartbeat is due
			}
			if isTimeout(err) && !late && grace > 0 {
				late = true
				continue
			}
			return survived, err
		}
		switch f.Type {
		case protocol.TypePong:
			if !awaiting || f.Seq != seq {
				return survived, errBadAck
			}
			if stats != nil {
				atomic.AddUint64(&stats.heartbeatsAck, 1)
				if late {
					atomic.AddUint64(&stats.lateAcks, 1)
				}
				stats.rtt.Record(clock.Since(sentAt))
				if !initial {
					atomic.AddUint64(&stats.intervalAcks, 1)
				}
			}
			survived = !initial
			initial, awaiting, late = false, false, false
			nextBeat = sentAt.Add(heartbeat)
		case protocol.TypeClose:
			return survived, &nodeClosedError{reason: f.Reason}
		case protocol.TypeProbe:
			conn.SetWriteDeadline(time.Now().Add(timeout))
			if ctx.Err() != nil {
				return survived, ctx.Err()
			}
			if err := protocol.WriteFrame(conn, protocol.Frame{Type: protocol.TypeProbeAck, Seq: f.Seq}); err != nil {
				return survived, err
			}
		default:
			return survived, protocol.ErrMalformed
		}
	}
}

// recordDropReason records one drop in exactly one bucket: bad ack, closed by the
// node with a reason, timeout (likely a silent NAT/middlebox drop), closed (peer
// EOF/FIN) or error (the rest).
func recordDropReason(err error, stats *Stats) {
	bucket, reason := DropReason(err)
	switch bucket {
	case "bad_ack":
		atomic.AddUint64(&stats.badAcks, 1)
	case "node_closed":
		atomic.AddUint64(&stats.dropNodeClosed, 1)
		switch reason {
		case protocol.ReasonIdleTimeout:
			atomic.AddUint64(&stats.nodeClosedIdle, 1)
		case protocol.ReasonSessionEnded:
			atomic.AddUint64(&stats.nodeClosedSession, 1)
		default:
			atomic.AddUint64(&stats.nodeClosedOther, 1)
		}
	case "timeout":
		atomic.AddUint64(&stats.dropTimeouts, 1)
	case "closed":
		atomic.AddUint64(&stats.dropClosed, 1)
	default:
		atomic.AddUint64(&stats.dropErrors, 1)
	}
}

// DropReason classifies a lost admitted connection. Only node_closed carries
// a reason from the node.
func DropReason(err error) (string, protocol.Reason) {
	var nc *nodeClosedError
	switch {
	case errors.Is(err, errBadAck):
		return "bad_ack", 0
	case errors.As(err, &nc):
		return "node_closed", nc.reason
	case isTimeout(err):
		return "timeout", 0
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "closed", 0
	default:
		return "error", 0
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// jitter returns a random duration in [d/2, d] (equal jitter): spread-out waits
// desynchronize the reconnect wave after a mass drop. Callers must keep
// slot.backoff itself un-jittered so the exponential progression stays clean.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	half := d / 2
	return half + time.Duration(mrand.Int63n(int64(half)+1))
}

func increaseBackoff(current, maximum time.Duration) time.Duration {
	if current <= 0 {
		current = 100 * time.Millisecond
	}
	current *= 2
	if current > maximum {
		return maximum
	}
	return current
}
