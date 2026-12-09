package stability

import (
	"maps"
	"slices"
	"sort"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

const (
	unreachable = "unreachable"
	loss        = "loss"
	latency     = "latency"
	drop        = "drop"
	address     = "address"
	route       = "route"
)

type window struct {
	start, end time.Time
	sent       uint64
	rtt        []time.Duration
	p95        time.Duration
	invalid    bool
	mature     bool // every probe's reply deadline has passed
	outage     bool // inside a confirmed unreachable interval
	disturbed  bool // a confirmed event intersects the baseline candidate
}

func (w window) lost() uint64 { return w.sent - uint64(len(w.rtt)) }

type vote struct {
	index int
	sign  int // +1 enters, -1 leaves, 0 abstains
}

type interval struct {
	recent [2]vote // the two preceding valid windows
	active *result.Event
	first  int
}

func (d *interval) candidate() (int, bool) {
	want := 1
	if d.active != nil {
		want = -1
	}
	for _, v := range d.recent {
		if v.sign == want {
			return v.index, true
		}
	}
	return 0, false
}

// settled truncates the window range at the earliest still reversible vote.
func (d *interval) settled(limit int) int {
	if i, ok := d.candidate(); ok {
		return min(i, limit)
	}
	return limit
}

type timeline struct {
	windows               []window
	events                []*result.Event // their At retains monotonic time until the result is built
	reach, losses, delays interval
	unreachableTime       time.Duration
	lossNext              int

	baselineSpan                   time.Duration
	baseline                       time.Duration
	baselineN                      uint64
	baseFirst, baseNext, delayNext int
	points                         []time.Time // points ahead of the latest resolved window
}

func (t *timeline) add(e result.Event) *result.Event {
	if e.Kind == route || e.Kind == unreachable {
		for _, other := range t.events {
			if e.At.Sub(other.At).Abs() <= 20*time.Second {
				switch {
				case e.Kind == unreachable && other.Kind == route:
					e.Params = map[string]any{"after_route": true}
				case e.Kind == route && other.Kind == unreachable:
					other.Params = map[string]any{"after_route": true}
				}
			}
		}
	}
	t.events = append(t.events, &e)
	return &e
}

func (t *timeline) point(e result.Event) {
	t.add(e)
	if t.baselineN != 0 {
		return
	}
	i := sort.Search(len(t.windows), func(i int) bool { return t.windows[i].end.After(e.At) })
	if i < len(t.windows) {
		t.windows[i].disturbed = true
		if i < t.baseNext {
			t.baseFirst = max(t.baseFirst, i+1)
		}
	} else {
		t.points = append(t.points, e.At)
	}
}

func (t *timeline) observe(w window) {
	t.points = slices.DeleteFunc(t.points, func(at time.Time) bool {
		if at.Before(w.end) {
			w.disturbed = true
			return true
		}
		return false
	})
	if stats.Sufficient(uint64(len(w.rtt)), 950) {
		w.p95 = stats.Quantile(w.rtt, 950)
	}
	i := len(t.windows)
	t.windows = append(t.windows, w)
	if !w.invalid && w.mature {
		t.update(&t.reach, unreachable, i, w.sent > 0 && len(w.rtt) == 0, len(w.rtt) > 0)
	}
	// Outages suppress loss starts, and either can disqualify baseline samples.
	// A second vote can backdate either transition by two valid windows.
	limit := t.reach.settled(i + 1)
	t.observeLoss(limit)
	t.findBaseline(t.losses.settled(limit))
	t.observeLatency()
}

func (t *timeline) observeLoss(limit int) {
	for ; t.lossNext < limit; t.lossNext++ {
		i := t.lossNext
		w := t.windows[i]
		if !w.invalid && w.mature {
			inOutage := w.outage || (t.reach.active != nil && i >= t.reach.first)
			t.update(&t.losses, loss, i, !inOutage && w.sent > 0 && 100*w.lost() >= 5*w.sent,
				100*w.lost() < w.sent)
		}
	}
}

func (t *timeline) update(d *interval, kind string, i int, enter, leave bool) {
	v := vote{index: i}
	if enter {
		v.sign = 1
	} else if leave {
		v.sign = -1
	}
	first, matched := d.candidate()
	d.recent[0], d.recent[1] = d.recent[1], v
	if !matched {
		return
	}
	switch {
	case d.active == nil && enter:
		d.first = first
		d.active = t.add(result.Event{At: t.windows[first].start, Kind: kind})
		t.peaks(d, i+1)
	case d.active != nil && leave:
		t.endInterval(d, first, t.windows[first].start, false)
	}
}

func (t *timeline) peaks(d *interval, limit int) {
	e := d.active
	var peak float64
	switch e.Kind {
	case loss:
		for _, w := range t.windows[d.first:limit] {
			if !w.invalid && w.sent > 0 {
				peak = max(peak, *result.Share("", w.lost(), w.sent).Value)
			}
		}
		e.Params = map[string]any{"peak_pct": peak}
	case latency:
		var p95 time.Duration
		for _, w := range t.windows[d.first:limit] {
			if !w.invalid {
				p95 = max(p95, w.p95)
			}
		}
		e.Params = map[string]any{"peak_ms": millis(p95), "baseline_ms": millis(t.baseline)}
	}
}

func millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func (t *timeline) endInterval(d *interval, limit int, end time.Time, open bool) {
	t.peaks(d, limit)
	e := d.active
	e.DurationMs, e.Open = end.Sub(e.At).Milliseconds(), open
	for i := d.first; i < limit; i++ {
		w := &t.windows[i]
		w.disturbed = true
		if e.Kind == unreachable {
			w.outage = true
			if !w.invalid {
				t.unreachableTime += w.end.Sub(w.start)
			}
		}
	}
	d.active = nil
}

func (t *timeline) findBaseline(limit int) {
	for ; t.baselineN == 0 && t.baseNext < limit; t.baseNext++ {
		i := t.baseNext
		w := t.windows[i]
		if w.invalid || !w.mature || w.disturbed || (t.reach.active != nil && i >= t.reach.first) ||
			(t.losses.active != nil && i >= t.losses.first) {
			t.baseFirst = i + 1
			continue
		}
		for t.baseFirst < i && w.end.Sub(t.windows[t.baseFirst+1].start) >= t.baselineSpan {
			t.baseFirst++
		}
		if w.end.Sub(t.windows[t.baseFirst].start) < t.baselineSpan {
			continue
		}
		var samples []time.Duration
		for _, part := range t.windows[t.baseFirst : i+1] {
			samples = append(samples, part.rtt...)
		}
		if len(samples) >= 100 {
			t.baseline, t.baselineN = stats.Quantile(samples, 500), uint64(len(samples))
			t.delayNext = i + 1
		}
	}
}

func (t *timeline) observeLatency() {
	for ; t.baselineN > 0 && t.delayNext < len(t.windows); t.delayNext++ {
		w := t.windows[t.delayNext]
		if w.invalid || !w.mature {
			continue
		}
		enough := stats.Sufficient(uint64(len(w.rtt)), 950)
		t.update(&t.delays, latency, t.delayNext, enough && w.p95 > t.baseline+50*time.Millisecond,
			enough && w.p95 < t.baseline+25*time.Millisecond)
	}
}

func (t *timeline) finish(end time.Time) {
	t.observeLoss(len(t.windows))
	t.findBaseline(len(t.windows)) // a last, unconfirmed vote was a spike
	t.observeLatency()
	for _, d := range []*interval{&t.reach, &t.losses, &t.delays} {
		if d.active != nil {
			t.endInterval(d, len(t.windows), end, true)
		}
	}
}

func eventUTC(e *result.Event) result.Event {
	out := *e
	out.At = e.At.UTC()
	out.Params = maps.Clone(e.Params)
	return out
}
