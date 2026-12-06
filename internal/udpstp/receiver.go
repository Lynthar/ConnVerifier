package udpstp

import (
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// history is how many of the latest sequence numbers a receiver keeps to tell a
// duplicate from a datagram that arrived late.
const history = 32

// Receiver measures one test's Load PDUs as they arrive and produces the feedback
// of each trial interval. Times are whole milliseconds, as the protocol carries
// them. It is safe for one goroutine taking PDUs and another making feedback.
type Receiver struct {
	p Params

	mu         sync.Mutex
	top        uint32 // highest sequence number so far; 0 before the first PDU
	seen       [history]uint32
	seenAt     int
	deltaMin   int32 // least receive time minus send time, ms: the clocks' offset and the least delay
	minUpdated bool
	echo       protocol.UDPSTPTime // the Status send time the last round trip was taken from
	rttMin     uint32
	rttVar     uint32
	statusLost uint32 // Status PDUs the sender missed, as it last told

	trial      protocol.UDPSTPCounts
	trialN     uint32
	trialBytes uint32
	trialStart time.Time

	sub      protocol.UDPSTPSubInterval
	subStart time.Time
	saved    protocol.UDPSTPSubInterval
	done     []protocol.UDPSTPSubInterval
	accum    time.Duration
	statuses uint32
	lastLoad time.Time
}

// NewReceiver returns a receiver for a test with those settings.
func NewReceiver(p Params) *Receiver {
	r := &Receiver{p: p, rttMin: protocol.UDPSTPNoDelay, rttVar: protocol.UDPSTPNoDelay}
	r.trial.DelayVarMin = protocol.UDPSTPNoDelay
	r.sub = emptySub()
	return r
}

func emptySub() protocol.UDPSTPSubInterval {
	return protocol.UDPSTPSubInterval{
		Counts: protocol.UDPSTPCounts{DelayVarMin: protocol.UDPSTPNoDelay}, RTTVarMin: protocol.UDPSTPNoDelay,
	}
}

// Load takes one Load PDU that arrived at at.
func (r *Receiver) Load(h protocol.UDPSTPLoad, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := r.top == 0
	if first {
		r.trialStart = at
	}
	r.lastLoad = at
	r.sub.Datagrams++
	r.sub.Bytes += uint64(h.Size)
	r.trialN++
	r.trialBytes += uint32(h.Size)

	late := false
	switch {
	case h.Seq > r.top:
		lost := h.Seq - r.top - 1
		r.trial.Lost += lost
		r.sub.Counts.Lost += lost
		r.top = h.Seq
	case r.recent(h.Seq):
		r.trial.Duplicated++
		r.sub.Counts.Duplicated++
		return
	default: // late: it was counted lost when a later one overtook it
		late = true
		r.trial.Reordered++
		r.sub.Counts.Reordered++
		r.trial.Lost -= min(r.trial.Lost, 1)
		r.sub.Counts.Lost -= min(r.sub.Counts.Lost, 1)
	}
	r.seen[r.seenAt] = h.Seq
	r.seenAt = (r.seenAt + 1) % history
	if late {
		return
	}

	now := protocol.UDPSTPTimeOf(at)
	if h.StatusTime != r.echo { // the sender has taken a newer Status PDU: one round trip
		r.echo = h.StatusTime
		r.statusLost = uint32(h.StatusLost)
		rtt := millis(now.Sub(h.StatusTime))
		switch held := int64(h.HeldMs); {
		case held <= rtt:
			rtt -= held
		case held == rtt+1: // each end rounded its own way
			rtt = 0
		}
		if rtt >= 0 {
			if uint32(rtt) < r.rttMin {
				r.rttMin, r.minUpdated = uint32(rtt), true
			}
			r.rttVar = uint32(rtt) - r.rttMin
			r.sub.RTTVarMin = min(r.sub.RTTVarMin, r.rttVar)
			r.sub.RTTVarMax = max(r.sub.RTTVarMax, r.rttVar)
		}
	}

	delta := int32(millis(now.Sub(h.Time)))
	if first {
		r.deltaMin, r.minUpdated = delta, true
		return
	}
	if delta < r.deltaMin {
		r.deltaMin, r.minUpdated = delta, true
	}
	v := uint32(delta - r.deltaMin)
	add(&r.trial, v)
	add(&r.sub.Counts, v)
}

func (r *Receiver) recent(seq uint32) bool {
	for _, s := range r.seen {
		if s == seq {
			return true
		}
	}
	return false
}

func add(c *protocol.UDPSTPCounts, delayVar uint32) {
	c.DelayVarMin = min(c.DelayVarMin, delayVar)
	c.DelayVarMax = max(c.DelayVarMax, delayVar)
	c.DelayVarSum += delayVar
	c.DelayVarCount++
}

func millis(d time.Duration) int64 { return d.Round(time.Millisecond).Milliseconds() }

// Status ends the trial interval at now and returns its feedback, with the last
// completed sub-interval; the caller adds the rate, the action and the
// authentication. It reports false until the first Load PDU has arrived: there is
// nothing to report on, and no Status PDU is sent.
func (r *Receiver) Status(now time.Time) (protocol.UDPSTPStatus, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.top == 0 {
		return protocol.UDPSTPStatus{}, false
	}
	r.statuses++
	st := protocol.UDPSTPStatus{
		Seq: r.statuses, SubIntSeq: uint32(len(r.done)), SubInt: r.saved, Trial: r.trial,
		ClockDeltaMin: r.deltaMin, RTTMin: r.rttMin, RTTVarSample: r.rttVar, DelayMinUpd: r.minUpdated,
		TrialMicros: uint32(now.Sub(r.trialStart).Microseconds()), TrialDatagram: r.trialN, TrialBytes: r.trialBytes,
		Time: protocol.UDPSTPTimeOf(now),
	}
	r.trial = protocol.UDPSTPCounts{DelayVarMin: protocol.UDPSTPNoDelay}
	r.trialN, r.trialBytes, r.trialStart = 0, 0, now
	r.rttVar, r.minUpdated = protocol.UDPSTPNoDelay, false

	// Sub-intervals are counted from the first Status PDU, and end with the Status
	// PDU nearest their length.
	switch {
	case r.subStart.IsZero():
		r.sub, r.subStart = emptySub(), now
	case now.Sub(r.subStart) > r.p.SubInt-r.p.TrialInt/2:
		d := now.Sub(r.subStart)
		r.accum += d
		r.sub.Micros, r.sub.AccumMs = uint32(d.Microseconds()), uint32(r.accum.Milliseconds())
		r.saved = r.sub
		r.done = append(r.done, r.sub)
		r.sub, r.subStart = emptySub(), now
	}
	return st, true
}

// SubIntervals returns the sub-intervals completed so far.
func (r *Receiver) SubIntervals() []protocol.UDPSTPSubInterval {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]protocol.UDPSTPSubInterval(nil), r.done...)
}

// LastLoad is when the latest Load PDU arrived, zero before the first.
func (r *Receiver) LastLoad() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastLoad
}

// StatusLost is how many Status PDUs the sender last said it had missed.
func (r *Receiver) StatusLost() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.statusLost
}

// SeqErrors is what the search counts as a trial interval's sequence errors:
// loss alone, a datagram that arrives late or twice having still arrived.
func SeqErrors(c protocol.UDPSTPCounts) uint32 { return c.Lost }

// DelayVar is the delay variation the search judges a trial interval by: the mean
// over its Load PDUs, or protocol.UDPSTPNoDelay when it measured none.
func DelayVar(c protocol.UDPSTPCounts) uint32 {
	if c.DelayVarCount == 0 {
		return protocol.UDPSTPNoDelay
	}
	return uint32((uint64(c.DelayVarSum)*10/uint64(c.DelayVarCount) + 5) / 10)
}
