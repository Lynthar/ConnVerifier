package udpstp

import (
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// Search is the load rate adjustment of RFC 9097 section 8.1 (algorithm B): each
// feedback moves the sending rate's row in the table. Until congestion is first
// confirmed, and below FastRows, it climbs HighSpeedDelta rows at a time; then
// it moves one row at a time for the rest of the test.
type Search struct {
	p     Params
	row   int
	bad   int // consecutive feedbacks over a threshold; stays once it confirms
	since time.Time
	waits int // lost-feedback timeouts in a row
}

// NewSearch starts a search at row 0.
func NewSearch(p Params) *Search { return &Search{p: p} }

// Row is the table row to send at.
func (s *Search) Row() int { return s.row }

// Congested reports whether congestion has been confirmed: SlowAdjThresh
// feedbacks in a row were over a threshold.
func (s *Search) Congested() bool { return s.bad >= s.p.SlowAdjThresh }

// Feedback takes one trial interval's sequence errors and delay variation in
// milliseconds, protocol.UDPSTPNoDelay for none measured, and returns the row to
// send at next. at is when the feedback arrived.
func (s *Search) Feedback(seqErr, delay uint32, at time.Time) int {
	s.since, s.waits = at, 0
	if delay == protocol.UDPSTPNoDelay {
		delay = s.p.LowThresh // no data: neither up nor, by delay, down
	}
	switch {
	case seqErr <= s.p.SeqErrThresh && delay < s.p.LowThresh:
		if s.row < FastRows && !s.Congested() {
			s.row, s.bad = min(s.row+s.p.HighSpeedDelta, FastRows), 0
		} else if s.row < Rows-1 {
			s.row++
		}
	case seqErr > s.p.SeqErrThresh || delay > s.p.UpperThresh:
		s.down()
	}
	return s.row
}

// Overdue treats feedback that did not come as feedback over a threshold: it
// returns the row to send at, having stepped down once for each timeout that passed
// by now. The first is the upper delay threshold and two trial intervals after
// the last feedback, each further one a trial interval later.
func (s *Search) Overdue(now time.Time) int {
	if s.since.IsZero() {
		s.since = now
	}
	for {
		limit := time.Duration(s.p.UpperThresh)*time.Millisecond + time.Duration(2+s.waits)*s.p.TrialInt
		if now.Sub(s.since) <= limit {
			return s.row
		}
		s.waits++
		s.down()
	}
}

func (s *Search) down() {
	s.bad++
	if s.row < FastRows && s.bad == s.p.SlowAdjThresh {
		s.row = max(s.row-3*s.p.HighSpeedDelta, 0)
	} else if s.row > 0 {
		s.row--
	}
}
