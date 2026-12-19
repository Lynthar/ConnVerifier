package capacity

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/progress"
)

// The ramp's method constants: the window of recent opens and its thresholds,
// the probe after a pause, how often the pace may halve, the share of units
// whose loss during confirmation means the path broke, and pushed-out units.
const (
	rampWindow      = 100
	rampWindowFails = 20
	rampConsecutive = 10
	rampProbes      = 10
	rampProbeOK     = 5
	rampHalvings    = 3
	rampBrokenShare = 10 // per cent
	rampEvictions   = 10
)

// outcome is how one attempt to open a unit ended.
type outcome int

const (
	opened outcome = iota
	portTaken
	portsOut
	hostResource
	netTimeout
	netUnreachable
	netReset
	netOther
	netHandshake
	rejectBusy
	rejectQuota
	rejectAuth
	rejectOther
)

// unit is one connection or mapping the ramp holds.
type unit interface {
	// close ends the unit at the end of the run.
	close()
}

// rampProto opens and keeps the units of one protocol; the ramp knows none.
type rampProto interface {
	// check names the check in progress events.
	check() string
	// open makes one unit from source local; err explains a failure.
	open(ctx context.Context, local netip.AddrPort) (unit, outcome, error)
	// keep holds u until it breaks or ctx ends.
	keep(ctx context.Context, u unit)
	// confirmWait is how long after t every unit still held has been answered since t.
	confirmWait() time.Duration
	// answeredSince reports whether u, still held, has been answered since t.
	answeredSince(u unit, t time.Time) bool
}

type rampEvent struct {
	id      uint64
	u       unit
	outcome outcome
	err     error
	broke   bool // a held unit broke
}

// ramp raises the units held at one pace until something stops it, then
// confirms how many stay up. Only run's goroutine touches its fields; the
// goroutines that open and keep units report back on events.
type ramp struct {
	proto      rampProto
	ports      *portPool
	ceiling    int
	rate       int
	host       hostLimits
	stopAt     time.Time
	family     string
	events     chan rampEvent
	done       chan struct{} // closed when run stops listening
	wg         sync.WaitGroup
	unitCtx    context.Context // ends every open and keep at shutdown
	nextID     uint64
	live       map[uint64]unit
	inflight   int
	portsTaken atomic.Uint64

	window      [rampWindow]bool // true: failed
	windowLen   int
	windowPos   int
	windowFails int
	consecutive int

	s rampSnapshot
}

func newRamp(proto rampProto, ports *portPool, ceiling, rate int, host hostLimits, stopAt time.Time, family string) *ramp {
	return &ramp{
		proto: proto, ports: ports, ceiling: ceiling, rate: rate, host: host,
		stopAt: stopAt, family: family,
		events: make(chan rampEvent), done: make(chan struct{}), live: make(map[uint64]unit),
	}
}

// run ramps and confirms, then closes every unit and returns once no goroutine
// of its own is left. ctx ending or the session's stop time end it at once.
func (r *ramp) run(ctx context.Context) rampSnapshot {
	unitCtx, cancelUnits := context.WithCancel(context.Background())
	r.unitCtx = unitCtx
	r.measure(ctx)
	close(r.done)
	cancelUnits()
	for _, u := range r.live {
		u.close()
	}
	r.wg.Wait()
	r.s.finalRate = uint64(r.rate)
	r.s.portsTaken = r.portsTaken.Load()
	return r.s
}

func (r *ramp) measure(ctx context.Context) {
	deadline := time.NewTimer(time.Until(r.stopAt))
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	w := waiter{r: r, ctx: ctx, deadline: deadline.C, tick: tick.C}
	start := time.Now()
	for {
		ok := r.raise(w)
		r.s.rampTime = time.Since(start)
		if ok {
			ok = r.confirm(w)
		}
		if !ok {
			r.s.active = int64(len(r.live))
			return
		}
		if r.s.stop != "" {
			return
		}
	}
}

// waiter handles events until a condition holds; it returns false, with the
// stop reason set, when the run is interrupted or the session ends first.
type waiter struct {
	r        *ramp
	ctx      context.Context
	deadline <-chan time.Time
	tick     <-chan time.Time
}

// wait serves events while more holds or until fires; tokens, when not nil,
// paces launches, which happen while launch says so.
func (w waiter) wait(more func() bool, until <-chan time.Time, tokens <-chan struct{}, launch func() bool, ramping bool) bool {
	r := w.r
	for more() {
		next := tokens
		if launch == nil || !launch() {
			next = nil
		}
		select {
		case <-w.ctx.Done():
			r.s.stop = limitInterrupted
			return false
		case <-w.deadline:
			r.s.stop = limitSession
			return false
		case <-w.tick:
			progress.Send(w.ctx, progress.Event{
				Kind: progress.Hold, Check: r.proto.check(), Family: r.family,
				Target: r.ceiling, Active: len(r.live), Drops: r.s.evicted,
			})
		case ev := <-r.events:
			r.handle(ev, ramping)
		case <-next:
			r.launch()
		case <-until:
			return true
		}
	}
	return true
}

// raise opens units at the pace until a stop reason is set.
func (r *ramp) raise(w waiter) bool {
	ctx, stopTokens := context.WithCancel(w.ctx)
	defer stopTokens()
	tokens := newRateLimiter(ctx, r.rate).tokens
	more := func() bool {
		switch {
		case r.s.stop != "":
		case len(r.live) >= r.ceiling:
			r.s.stop = limitCeiling
		case r.host.fdLimit > 0 && uint64(len(r.live)+r.inflight)+fdReserve >= r.host.fdLimit:
			r.s.stop = limitHostFD
		case r.host.flowLimit > 0 && uint64(len(r.live)+r.inflight)+flowReserve >= r.host.flowLimit:
			r.s.stop = limitHostFlows
		}
		return r.s.stop == ""
	}
	room := func() bool { return len(r.live)+r.inflight < r.ceiling }
	return w.wait(more, nil, tokens, room, true)
}

// confirm lets the opens in flight finish and holds one confirmation round.
// After a network or push-out stop it probes: new units still opening mean the
// pace was refused (halve it and clear the stop, so raise goes on) or old units
// are being pushed out. Otherwise, a tenth or more of the most units ever held
// gone by the round's end means the path broke.
func (r *ramp) confirm(w waiter) bool {
	if !w.wait(func() bool { return r.inflight > 0 }, nil, nil, nil, false) {
		return false
	}
	t0 := time.Now()
	round := time.NewTimer(r.proto.confirmWait())
	defer round.Stop()
	if !w.wait(func() bool { return true }, round.C, nil, nil, false) {
		return false
	}
	held := uint64(r.answered(t0))
	r.s.confirmation = rampConfirmation{initial: r.s.peak, lost: r.s.peak - min(r.s.peak, held)}
	broke := held*100 < r.s.peak*(100-rampBrokenShare)
	if r.s.stop != limitNetwork && r.s.stop != limitEviction {
		if broke {
			r.s.stop = limitBroken
		}
		r.s.active = int64(held)
		return true
	}

	before, first := r.s.connects, r.nextID
	room := func() bool { return r.nextID-first < rampProbes }
	ctx, stopTokens := context.WithCancel(w.ctx)
	ok := w.wait(func() bool { return room() || r.inflight > 0 }, nil, newRateLimiter(ctx, r.rate).tokens, room, false)
	stopTokens()
	if !ok {
		return false
	}
	passed := r.s.connects-before >= rampProbeOK
	switch {
	case passed && r.s.stop == limitEviction:
		r.s.evicted = before - min(before, held) // every unit admitted and no longer up was pushed out
		r.s.active = int64(held)
	case passed && r.s.halvings == rampHalvings:
		r.s.stop = limitRate
		r.s.active = int64(r.answered(t0))
	case passed:
		r.s.halvings++
		r.rate = max(1, r.rate/2)
		r.resetWindow()
		r.s.stop = ""
	case broke:
		r.s.stop = limitBroken
	default:
		r.s.stop = limitNetwork
		r.s.active = int64(r.answered(t0))
	}
	return true
}

// answered counts the units held now that have been answered since t.
func (r *ramp) answered(t time.Time) int {
	n := 0
	for _, u := range r.live {
		if r.proto.answeredSince(u, t) {
			n++
		}
	}
	return n
}

// launch starts one open; it takes source ports until one can be bound.
func (r *ramp) launch() {
	r.nextID++
	id := r.nextID
	r.inflight++
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ev := rampEvent{id: id}
		for {
			local, ok := r.ports.take()
			if !ok {
				ev.outcome = portsOut
				break
			}
			ev.u, ev.outcome, ev.err = r.proto.open(r.unitCtx, local)
			if ev.outcome != portTaken {
				break
			}
			r.portsTaken.Add(1)
		}
		select {
		case r.events <- ev:
		case <-r.done:
			if ev.u != nil {
				ev.u.close()
			}
			return
		}
		if ev.outcome != opened {
			return
		}
		r.proto.keep(r.unitCtx, ev.u)
		if r.unitCtx.Err() == nil {
			select {
			case r.events <- rampEvent{id: id, broke: true}:
			case <-r.done:
			}
		}
	}()
}

// handle books one event; while ramping, a held unit that breaks was pushed out.
func (r *ramp) handle(ev rampEvent, ramping bool) {
	if ev.broke {
		if _, ok := r.live[ev.id]; !ok {
			return
		}
		if ramping {
			r.s.evicted++
			if r.s.evicted >= rampEvictions {
				r.stopFor(limitEviction)
			}
		}
		delete(r.live, ev.id)
		return
	}
	r.inflight--
	if ev.outcome != portsOut {
		r.s.portsUsed++
	}
	if ev.err != nil {
		r.s.lastError = ev.err.Error()
	}
	switch ev.outcome {
	case opened:
		r.s.connects++
		r.live[ev.id] = ev.u
		r.s.peak = max(r.s.peak, uint64(len(r.live)))
		r.record(false)
	case portsOut:
		r.stopFor(limitHostPorts)
	case hostResource:
		r.s.dialErrorsHost++
		r.stopFor(limitHostResource)
	case netTimeout:
		r.s.timeouts++
		r.record(true)
	case netUnreachable:
		r.s.unreachable++
		r.record(true)
	case netReset:
		r.s.resets++
		r.record(true)
	case netOther:
		r.s.otherErrors++
		r.record(true)
	case netHandshake:
		r.s.handshakeErrors++
		r.record(true)
	case rejectBusy:
		r.s.rejectedBusy++
		r.stopFor(limitNodeBusy)
	case rejectQuota:
		r.s.rejectedQuota++
		r.stopFor(limitNodeQuota)
	case rejectAuth:
		r.s.rejectedAuth++
	case rejectOther:
		r.s.rejectedOther++
	}
}

func (r *ramp) stopFor(reason rampLimit) {
	if r.s.stop == "" {
		r.s.stop = reason
	}
}

// record adds an open to the window and stops the ramp when the path refuses.
func (r *ramp) record(failed bool) {
	if r.windowLen == rampWindow && r.window[r.windowPos] {
		r.windowFails--
	}
	r.window[r.windowPos] = failed
	r.windowPos = (r.windowPos + 1) % rampWindow
	r.windowLen = min(r.windowLen+1, rampWindow)
	if failed {
		r.windowFails++
		r.consecutive++
	} else {
		r.consecutive = 0
	}
	if r.windowFails >= rampWindowFails || r.consecutive >= rampConsecutive {
		r.stopFor(limitNetwork)
	}
}

func (r *ramp) resetWindow() {
	r.window = [rampWindow]bool{}
	r.windowLen, r.windowPos, r.windowFails, r.consecutive = 0, 0, 0, 0
}
