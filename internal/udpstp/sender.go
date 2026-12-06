package udpstp

import (
	"context"
	"math/rand/v2"
	"runtime"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	// A sender sleeps to within sleepMargin of its next burst and then yields in a
	// loop: timers alone are a millisecond coarse on Linux and Windows.
	sleepMargin = 2 * time.Millisecond
	// lateBy is how late a burst must leave to be counted late.
	lateBy = time.Millisecond
	// catchUp is the most bursts of one transmitter sent together after falling
	// behind; what is due beyond that is left unsent, and shows as sent under offered.
	catchUp = 10
	// quiet is how long nothing may arrive before a sender tells its peer so.
	quiet = time.Second
)

// SenderStats are what a sender did. Bytes are IP packets'.
type SenderStats struct {
	Offered   uint64 // what the rates it was given asked for, until it began to stop
	Sent      uint64 // what left of that
	Datagrams uint64
	Refused   uint64 // datagrams the system would not take; they used no sequence number
	Late      uint64 // bursts that left more than a millisecond late
	Spent     bool   // the byte budget ran out
}

// Sender sends one test's Load PDUs at the rate it is told, and echoes the latest
// Status PDU's send time so the receiver can take round trips.
type Sender struct {
	ipv6 bool
	take func(n int) int // grants up to n bytes of budget; nil: no budget

	mu         sync.Mutex
	rate       protocol.UDPSTPRate
	stopping   bool
	last       bool // one stopping PDU ends the run
	statusSeq  uint32
	statusLost uint16
	statusTime protocol.UDPSTPTime
	statusAt   time.Time
	heard      time.Time
	stats      SenderStats

	seq uint32 // Run's alone
}

// NewSender returns a sender that starts at rate. take, when not nil, is asked
// for each datagram's UDP payload bytes before it leaves and returns how many it
// grants; at the first datagram not granted in full the sender starts stopping,
// and what it sends to say so is not asked for.
func NewSender(rate protocol.UDPSTPRate, ipv6 bool, take func(n int) int) *Sender {
	return &Sender{rate: rate, ipv6: ipv6, take: take}
}

// SetRate changes the rate from the next burst on.
func (s *Sender) SetRate(r protocol.UDPSTPRate) {
	s.mu.Lock()
	s.rate = r
	s.mu.Unlock()
}

// Status takes a Status PDU that arrived at at: its send time goes back in the
// Load PDUs that follow, and a gap in its sequence numbers is counted.
func (s *Sender) Status(st protocol.UDPSTPStatus, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case st.Seq > s.statusSeq:
		s.statusLost = uint16(min(st.Seq-s.statusSeq-1, 0xFFFE))
		s.statusSeq = st.Seq
	default:
		s.statusLost = 0xFFFF // out of order
	}
	s.statusTime, s.statusAt, s.heard = st.Time, at, at
}

// Stop makes every later Load PDU say the test stops, one per burst. With last,
// Run returns once it has sent one: the client's confirmation of a server's stop.
func (s *Sender) Stop(last bool) {
	s.mu.Lock()
	s.stopping, s.last = true, last
	s.mu.Unlock()
}

// Stats returns what the sender has done so far.
func (s *Sender) Stats() SenderStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Run sends until ctx ends or a last stopping PDU has left.
// write sends one datagram. It occupies a thread: between bursts closer than a few
// milliseconds it does not sleep.
func (s *Sender) Run(ctx context.Context, write func([]byte) error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	buf := make([]byte, fullPayload)
	var next [2]time.Time // each transmitter's next burst; zero: not running
	for ctx.Err() == nil {
		s.mu.Lock()
		rate := s.rate
		s.mu.Unlock()
		now := clock.Now()
		intervals := [2]time.Duration{time.Duration(rate.Interval1) * time.Microsecond, time.Duration(rate.Interval2) * time.Microsecond}
		tx := -1
		for i, d := range intervals {
			switch {
			case d == 0:
				next[i] = time.Time{}
				continue
			case next[i].IsZero() || next[i].Sub(now) > d: // newly running, or now faster
				next[i] = now.Add(d)
			}
			if tx < 0 || next[i].Before(next[tx]) {
				tx = i
			}
		}
		if tx < 0 { // a rate that sends nothing: wait for another
			wait(ctx, now.Add(time.Millisecond))
			continue
		}
		wait(ctx, next[tx])
		if ctx.Err() != nil {
			return
		}
		late := clock.Since(next[tx])
		due := 1 + int(late/intervals[tx])
		next[tx] = next[tx].Add(time.Duration(due) * intervals[tx])
		if s.bursts(tx, rate, due, late > lateBy, buf, write) {
			return
		}
	}
}

// bursts sends the due bursts of transmitter tx, at most catchUp of them, and
// reports whether the run is over.
func (s *Sender) bursts(tx int, rate protocol.UDPSTPRate, due int, late bool, buf []byte, write func([]byte) error) bool {
	payload, burst, addon := rate.Payload1, int(rate.Burst1), uint32(0)
	if tx == 1 {
		payload, burst, addon = rate.Payload2, int(rate.Burst2), rate.Addon2
	}
	full := wireSize(payload, s.ipv6)
	closing := wireSize(addon&^protocol.UDPSTPRandomSize, s.ipv6)
	random := addon&protocol.UDPSTPRandomSize != 0
	offered := burst * IPBytes(full, s.ipv6)
	switch {
	case addon == 0:
	case random:
		offered += IPBytes((closing+minSize(s.ipv6))/2, s.ipv6)
	default:
		offered += IPBytes(closing, s.ipv6)
	}

	s.mu.Lock()
	h := protocol.UDPSTPLoad{StatusLost: s.statusLost, StatusTime: s.statusTime}
	statusAt, heard, stopping, last := s.statusAt, s.heard, s.stopping, s.last
	s.mu.Unlock()
	if stopping {
		h.Action = protocol.UDPSTPStop2
	}
	var st SenderStats
	over := false
	send := func(n int) {
		if !stopping && s.take != nil && s.take(n) < n {
			st.Spent, stopping = true, true
			h.Action = protocol.UDPSTPStop2
			return
		}
		now := clock.Now()
		h.Seq, h.Size, h.Time = s.seq+1, uint16(n), protocol.UDPSTPTimeOf(now)
		h.RxStopped = !heard.IsZero() && now.Sub(heard) >= quiet
		if !statusAt.IsZero() {
			h.HeldMs = uint16(min(millis(now.Sub(statusAt)), 0xFFFF))
		}
		h.Put(buf)
		if write(buf[:n]) != nil {
			st.Refused++
			return
		}
		s.seq++
		st.Datagrams++
		if !stopping { // what says the test stops is not the test's traffic
			st.Sent += uint64(IPBytes(n, s.ipv6))
		}
		over = stopping && last
	}
	for range min(due, catchUp) {
		for i := 0; i < burst && !over; i++ {
			send(full)
			if stopping { // a stopping burst is one datagram
				break
			}
		}
		if addon != 0 && !over && !(stopping && burst > 0) {
			n := closing
			if random {
				n = minSize(s.ipv6) + rand.IntN(max(closing-minSize(s.ipv6), 0)+1)
			}
			send(n)
		}
		if over {
			break
		}
	}

	s.mu.Lock()
	if st.Spent {
		s.stats.Spent, s.stopping = true, true
	}
	if !stopping || st.Spent {
		s.stats.Offered += uint64(offered) * uint64(due)
	}
	s.stats.Sent += st.Sent
	s.stats.Datagrams += st.Datagrams
	s.stats.Refused += st.Refused
	if late {
		s.stats.Late++
	}
	s.mu.Unlock()
	return over
}

// wait returns at t or when ctx ends. Far from t it sleeps; near it, it yields to
// other goroutines in a loop.
func wait(ctx context.Context, t time.Time) {
	for ctx.Err() == nil {
		d := t.Sub(clock.Now())
		switch {
		case d <= 0:
			return
		case d > sleepMargin:
			timer := time.NewTimer(d - sleepMargin)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		default:
			runtime.Gosched()
		}
	}
}
