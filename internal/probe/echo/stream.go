// Package echo runs the probe streams that measure round trips to a node: STAMP
// over UDP and PING/PONG on an admitted data-plane connection, each sent on a
// Poisson schedule and resolved against a waiting time.
package echo

import (
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
)

// errSkip from a send function means that probe never left, and sending goes on;
// any other error ends the stream.
var errSkip = errors.New("probe not sent")

// Stream is one probe stream: Probes in send order, and Arrivals, the indexes of
// probes in the order their first reply came. While it runs, the sender and the
// reader share it under mu; once run returns it is the caller's.
type Stream struct {
	mu       sync.Mutex
	Probes   []Probe
	Arrivals []int
}

// add records a reply to probe i; out-of-range indexes are ignored, so a corrupted
// or foreign reply cannot touch another probe.
func (s *Stream) add(i uint64, r Reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= uint64(len(s.Probes)) {
		return
	}
	if len(s.Probes[i].Replies) == 0 {
		s.Arrivals = append(s.Arrivals, int(i))
	}
	s.Probes[i].Replies = append(s.Probes[i].Replies, r)
}

// RTTs returns the round trips, to the first reply, of the probes sent at or
// after since that have one. It may be called while the stream runs.
func (s *Stream) RTTs(since time.Time) []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	var d []time.Duration
	for _, p := range s.Probes {
		if !p.Planned.IsZero() && !p.Sent.Before(since) && len(p.Replies) > 0 {
			d = append(d, p.Replies[0].At.Sub(p.Sent))
		}
	}
	return d
}

// Window returns the resolved send count and on-time first-reply RTTs for
// sends in [start, end), as observed through observed. It can be read live.
func (s *Stream) Window(start, end, observed time.Time, wait time.Duration) (sent uint64, rtts []time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	first := sort.Search(len(s.Probes), func(i int) bool { return !s.Probes[i].Sent.Before(start) })
	for _, p := range s.Probes[first:] {
		if !p.Sent.Before(end) {
			break
		}
		if p.Planned.IsZero() {
			continue
		}
		deadline := p.Sent.Add(wait)
		if len(p.Replies) > 0 && !p.Replies[0].At.After(deadline) && !p.Replies[0].At.After(observed) {
			rtts = append(rtts, p.Replies[0].At.Sub(p.Sent))
		} else if deadline.After(observed) {
			continue
		}
		sent++
	}
	return sent, rtts
}

// run sends one probe per offset until stop is closed, waits tmax after the last,
// then stops read by moving conn's read deadline to when it stopped — once, so no
// later deadline can undo it. ctx, a send error or the reader end it at once. It
// drops probes that never left and returns when it stopped.
func (s *Stream) run(ctx context.Context, conn net.Conn, offsets []time.Duration, stop <-chan struct{}, tmax time.Duration, send func(i int, now time.Time) error, read func()) time.Time {
	s.mu.Lock()
	s.Probes = make([]Probe, 0, len(offsets))
	s.mu.Unlock()
	readerDone := make(chan struct{})
	go func() { defer close(readerDone); read() }()

	start := clock.Now()
	last := start
	timer := time.NewTimer(0)
	defer timer.Stop()
	<-timer.C
	skipped := false
sending:
	for i, off := range offsets {
		planned := start.Add(off)
		timer.Reset(time.Until(planned))
		select {
		case <-ctx.Done():
			break sending
		case <-stop:
			break sending
		case <-timer.C:
		}
		now := clock.Now()
		s.mu.Lock()
		s.Probes = append(s.Probes, Probe{Sent: now})
		s.mu.Unlock()
		if err := send(i, now); err != nil {
			skipped = true
			if !errors.Is(err, errSkip) {
				break
			}
			continue
		}
		s.mu.Lock()
		s.Probes[i].Planned = planned // publish the send to live windows only once it succeeded
		s.mu.Unlock()
		last = now
	}
	timer.Reset(time.Until(last.Add(tmax)))
	waited := false
	select {
	case <-ctx.Done():
	case <-timer.C:
		waited = true
	case <-readerDone:
	}
	end := clock.Now()
	if waited && end.Before(last.Add(tmax)) {
		end = last.Add(tmax) // on Windows the runtime's timers and clock differ by a step
	}
	conn.SetReadDeadline(end)
	<-readerDone

	if !skipped {
		return end
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []Probe
	keep := make([]int, len(s.Probes))
	for i, p := range s.Probes {
		keep[i] = -1
		if !p.Planned.IsZero() {
			keep[i] = len(kept)
			kept = append(kept, p)
		}
	}
	var arrivals []int
	for _, i := range s.Arrivals {
		if keep[i] >= 0 {
			arrivals = append(arrivals, keep[i])
		}
	}
	s.Probes, s.Arrivals = kept, arrivals
	return end
}
