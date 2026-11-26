package ports

import (
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
)

// class is what one attempt on one port showed. A port's result is its best
// attempt, so the order matters: any answer from the node beats every failure.
type class uint8

const (
	untried class = iota
	noAnswer
	refused
	intercepted
	rewritten
	open
)

func (c class) reached() bool { return c >= rewritten }

// attempt is one probe's outcome. again marks one that showed nothing about the
// network and is repeated: the node refused it for its rate, or the local port
// pool needed another port. local holds why this host could not send it.
type attempt struct {
	class    class
	again    bool
	local    error
	otherSrc bool // the probe reached the node from another address than the session's
}

// prober probes one protocol. try blocks for at most the attempt's timeouts.
type prober interface {
	try(ctx context.Context, port uint16, slot int) attempt
	lifetime(c class) time.Duration // how long a router keeps state for an attempt that ended so
	maxLifetime() time.Duration
	lateOpen() []uint16 // ports whose reply came after their attempt gave up
}

type scanConfig struct {
	rate, states         int // probes per second; router states the scan may hold
	slots                int
	control              time.Duration // between control probes
	passGap              time.Duration // at least this between two attempts on a port
	minPasses, maxPasses int
	maxPaused            time.Duration
	maxPauses            int
	maxInFlight          int
	progress             func(Progress)
}

// Progress is the state of a scan, for a progress line.
type Progress struct {
	Pass, Done, Total, Reached int
	Paused                     bool
}

// scanResult is what a scan found. best is indexed by port.
type scanResult struct {
	best           *[65536]class
	tested         []uint16 // sorted
	attempted      portSet  // ports with a counted attempt
	local          portSet  // ports this host failed to send to
	localErr       string
	otherSrc       int
	tries          *[65536]uint8 // counted attempts per port
	passes, pauses int
	rate, states   int // at the end, after any halving
	controlSent    uint64
	controlLost    uint64
	controlRTT     []time.Duration
	aborted        bool // the control guard stopped the scan
}

// liveStates estimates the router states a run's probes hold: each counts until
// the expiry its outcome implies, the longest one while it is in flight. One is
// shared by every scan of a run, since all their states sit in the same tables.
type liveStates struct {
	mu       sync.Mutex
	byExpiry map[int64]int // unix second → probes expiring then
	total    int
}

func newLiveStates() *liveStates { return &liveStates{byExpiry: make(map[int64]int)} }

func (l *liveStates) add(exp time.Time) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addLocked(exp)
}

func (l *liveStates) addLocked(exp time.Time) int64 {
	k := exp.Unix() + 1
	l.byExpiry[k]++
	l.total++
	return k
}

func (l *liveStates) move(k int64, exp time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byExpiry[k]--; l.byExpiry[k] <= 0 {
		delete(l.byExpiry, k)
	}
	l.total--
	l.addLocked(exp)
}

func (l *liveStates) live(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, n := range l.byExpiry {
		if k <= now.Unix() {
			l.total -= n
			delete(l.byExpiry, k)
		}
	}
	return l.total
}

type pendingAttempt struct {
	port uint16
	sent time.Time
	a    attempt
}

type controlResult struct {
	sent  time.Time
	known bool // false when the probe said nothing: the node refused it for rate
	ok    bool
	took  time.Duration
}

// scanner runs one scan. Everything below mu is guarded by it.
type scanner struct {
	cfg     scanConfig
	p       prober
	control uint16
	rng     *rand.Rand
	wg      sync.WaitGroup

	mu           sync.Mutex
	res          scanResult
	rate, states int
	nextSend     time.Time
	live         *liveStates
	queue        []uint16
	again        map[uint16]int
	inFlight     int
	pending      []pendingAttempt
	pass         int
	flips        int
	lastSend     time.Time
	// The control guard: control results are applied in the order they were sent.
	ctlNext, ctlSeq int
	ctlResults      map[int]controlResult
	okRun, failRun  int
	suspect         time.Time // send time of the first failed control of the current run
	lastOK          time.Time // send time of the latest control that came back
	paused          bool
	pauseStart      time.Time
	pausedTotal     time.Duration
	windows         [][2]time.Time // spans a pause voided
}

const maxAgain = 10 // repeats of one port that showed nothing before it counts as unsendable

func newScanner(p prober, control uint16, ports []uint16, cfg scanConfig, live *liveStates, rng *rand.Rand) *scanner {
	s := &scanner{
		cfg: cfg, p: p, control: control, rng: rng,
		rate: cfg.rate, states: cfg.states,
		live:       live,
		again:      make(map[uint16]int),
		ctlResults: make(map[int]controlResult),
	}
	s.res.best = new([65536]class)
	s.res.tries = new([65536]uint8)
	s.res.tested = ports
	return s
}

// run probes every port, then the ones not reached again, pass after pass:
// at least minPasses, until a pass reaches no new port or maxPasses is done.
// It stops early when ctx ends or the control guard gives up.
func (s *scanner) run(ctx context.Context) scanResult {
	stop := make(chan struct{})
	s.wg.Go(func() { s.controls(ctx, stop) })
	defer func() {
		close(stop)
		s.wg.Wait()
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for pass := 1; pass <= s.cfg.maxPasses; pass++ {
		s.mu.Lock()
		s.pass, s.flips = pass, 0
		var todo []uint16
		for _, p := range s.res.tested {
			if !s.res.best[p].reached() {
				todo = append(todo, p)
			}
		}
		s.rng.Shuffle(len(todo), func(i, j int) { todo[i], todo[j] = todo[j], todo[i] })
		s.queue = todo
		total := len(todo)
		s.mu.Unlock()
		if total == 0 {
			break
		}
		if !s.runPass(ctx, tick.C, total) {
			break
		}
		s.mu.Lock()
		for _, p := range s.p.lateOpen() {
			if !s.res.best[p].reached() {
				s.res.best[p] = open
				s.flips++
			}
		}
		s.res.passes = pass
		flips, last := s.flips, s.lastSend
		s.mu.Unlock()
		if pass >= s.cfg.minPasses && flips == 0 {
			break
		}
		if pass < s.cfg.maxPasses && !sleepUntil(ctx, last.Add(s.cfg.passGap)) {
			break
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.p.lateOpen() {
		s.res.best[p] = max(s.res.best[p], open)
	}
	s.res.rate, s.res.states = s.rate, s.states
	return s.res
}

// runPass dispatches the queue and waits for every attempt to settle. It reports
// false when the scan must stop.
func (s *scanner) runPass(ctx context.Context, tick <-chan time.Time, total int) bool {
	for {
		select {
		case <-tick:
			s.report(total)
		default:
		}
		s.mu.Lock()
		if s.paused && s.pausedTotal+time.Since(s.pauseStart) > s.cfg.maxPaused {
			s.res.aborted = true
		}
		stopping := ctx.Err() != nil || s.res.aborted
		if stopping || (len(s.queue) == 0 && s.inFlight == 0 && len(s.pending) == 0) {
			s.mu.Unlock()
			s.drain()
			return !stopping
		}
		wait := s.turn(time.Now())
		var port uint16
		var key int64
		var sent time.Time
		if wait == 0 {
			port, s.queue = s.queue[0], s.queue[1:]
			sent = time.Now()
			key = s.live.add(sent.Add(s.p.maxLifetime()))
			s.inFlight++
			s.lastSend = sent
		}
		s.mu.Unlock()
		if wait > 0 {
			sleepFor(ctx, wait)
			continue
		}
		slot := s.rng.IntN(s.cfg.slots)
		s.wg.Go(func() {
			a := s.p.try(ctx, port, slot)
			s.resolve(ctx, port, sent, key, a)
		})
	}
}

// turn is how long to wait before the next probe may go: none while the queue
// has a port, the guard is not paused, the states and in-flight budgets have room
// and the rate allows.
func (s *scanner) turn(now time.Time) time.Duration {
	const poll = 20 * time.Millisecond
	switch {
	case len(s.queue) == 0, s.paused, s.inFlight >= s.cfg.maxInFlight, s.live.live(now) >= s.states:
		return poll
	case now.Before(s.nextSend):
		return s.nextSend.Sub(now)
	}
	gap := time.Second / time.Duration(s.rate)
	if earliest := now.Add(-gap); s.nextSend.Before(earliest) {
		s.nextSend = earliest // no burst after an idle spell
	}
	s.nextSend = s.nextSend.Add(gap)
	return 0
}

func (s *scanner) resolve(ctx context.Context, port uint16, sent time.Time, key int64, a attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inFlight--
	s.live.move(key, time.Now().Add(s.p.lifetime(a.class)))
	switch {
	case ctx.Err() != nil:
	case a.again:
		if s.again[port]++; s.again[port] > maxAgain {
			s.res.local.add(port)
		} else {
			s.queue = append(s.queue, port)
		}
	case a.local != nil:
		s.res.local.add(port)
		if s.res.localErr == "" {
			s.res.localErr = a.local.Error()
		}
	case a.class.reached():
		s.record(pendingAttempt{port: port, sent: sent, a: a})
	default:
		s.pending = append(s.pending, pendingAttempt{port: port, sent: sent, a: a})
		s.settle()
	}
}

// record counts an attempt as a measurement of its port.
func (s *scanner) record(pa pendingAttempt) {
	p := pa.port
	s.res.attempted.add(p)
	if !s.res.best[p].reached() {
		s.res.tries[p]++
	}
	if pa.a.class > s.res.best[p] {
		if pa.a.class.reached() && s.pass >= 2 && !s.res.best[p].reached() {
			s.flips++
		}
		s.res.best[p] = pa.a.class
		if pa.a.otherSrc && pa.a.class == open {
			s.res.otherSrc++
		}
	}
}

// settle decides the attempts that found nothing. One sent inside a span a pause
// voided is repeated; one that a later control probe vouches for, with no failed
// control at or before it still open, counts. The rest wait for the guard.
func (s *scanner) settle() {
	keep := s.pending[:0]
	for _, pa := range s.pending {
		switch {
		case s.voided(pa.sent):
			s.queue = append(s.queue, pa.port)
		case s.lastOK.After(pa.sent) && (s.suspect.IsZero() || s.suspect.After(pa.sent)):
			s.record(pa)
		default:
			keep = append(keep, pa)
		}
	}
	s.pending = keep
}

func (s *scanner) voided(t time.Time) bool {
	for _, w := range s.windows {
		if !t.Before(w[0]) && !t.After(w[1]) {
			return true
		}
	}
	return false
}

// controls probes the control port every cfg.control until stop. They stay out
// of the states budget, which they could otherwise fill when it is small: one a
// period holds at most a lifetime's worth of periods.
func (s *scanner) controls(ctx context.Context, stop <-chan struct{}) {
	t := time.NewTicker(s.cfg.control)
	defer t.Stop()
	slot := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-t.C:
		}
		s.mu.Lock()
		seq := s.ctlSeq
		s.ctlSeq++
		sent := time.Now()
		s.mu.Unlock()
		slot = (slot + 1) % s.cfg.slots
		ctlSlot := slot
		s.wg.Go(func() {
			start := clock.Now()
			a := s.p.try(ctx, s.control, ctlSlot)
			took := clock.Since(start)
			s.mu.Lock()
			defer s.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			s.ctlResults[seq] = controlResult{sent: sent, known: !a.again && a.local == nil, ok: a.class == open, took: took}
			for {
				r, ok := s.ctlResults[s.ctlNext]
				if !ok {
					break
				}
				delete(s.ctlResults, s.ctlNext)
				s.ctlNext++
				s.applyControl(r)
			}
		})
	}
}

// applyControl moves the guard: two failed controls in a row pause the scan and
// halve its rate and states, three that come back resume it and void the span
// from the first failure; the fifth pause stops the scan.
func (s *scanner) applyControl(r controlResult) {
	if !r.known {
		return
	}
	s.res.controlSent++
	if r.ok {
		s.res.controlRTT = append(s.res.controlRTT, r.took)
		s.okRun++
		s.failRun = 0
		if r.sent.After(s.lastOK) {
			s.lastOK = r.sent
		}
		switch {
		case s.paused && s.okRun >= 3:
			s.paused = false
			s.pausedTotal += time.Since(s.pauseStart)
			s.windows = append(s.windows, [2]time.Time{s.suspect, r.sent})
			s.suspect = time.Time{}
		case !s.paused:
			s.suspect = time.Time{} // a lone loss
		}
	} else {
		s.res.controlLost++
		s.failRun++
		s.okRun = 0
		if s.suspect.IsZero() {
			s.suspect = r.sent
		}
		if !s.paused && s.failRun >= 2 {
			s.paused = true
			s.pauseStart = time.Now()
			s.res.pauses++
			s.rate = max(s.rate/2, 1)
			s.states = max(s.states/2, 16)
			if s.res.pauses >= s.cfg.maxPauses {
				s.res.aborted = true
			}
		}
	}
	s.settle()
}

// drain waits for the attempts in flight; what is still pending then was never
// vouched for and stays untested.
func (s *scanner) drain() {
	for {
		s.mu.Lock()
		n := s.inFlight
		s.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *scanner) report(total int) {
	if s.cfg.progress == nil {
		return
	}
	s.mu.Lock()
	pr := Progress{Pass: s.pass, Total: total, Done: total - len(s.queue) - s.inFlight - len(s.pending), Paused: s.paused}
	for _, p := range s.res.tested {
		if s.res.best[p].reached() {
			pr.Reached++
		}
	}
	s.mu.Unlock()
	s.cfg.progress(pr)
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	if d := time.Until(t); d > 0 {
		return sleepFor(ctx, d)
	}
	return ctx.Err() == nil
}
