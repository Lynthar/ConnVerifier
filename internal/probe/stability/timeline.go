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
	routeSpan   = 20 * time.Second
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

// Window is one resolved observation, with UTC boundaries and RTTs in milliseconds.
type Window struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Sent     uint64    `json:"sent"`
	Received uint64    `json:"received"`
	MinMs    *float64  `json:"min_ms"`
	P50Ms    *float64  `json:"p50_ms"`
	P95Ms    *float64  `json:"p95_ms"`
	MaxMs    *float64  `json:"max_ms"`
	Invalid  bool      `json:"invalid"`
	Drops    uint64    `json:"drops"`
}

func (w window) record(drops uint64) Window {
	n := uint64(len(w.rtt))
	out := Window{Start: w.start.UTC(), End: w.end.UTC(), Sent: w.sent, Received: n, Invalid: w.invalid, Drops: drops}
	if n > 0 {
		out.MinMs = new(millis(slices.Min(w.rtt)))
		out.MaxMs = new(millis(slices.Max(w.rtt)))
	}
	if stats.Sufficient(n, 500) {
		out.P50Ms = new(millis(stats.Quantile(w.rtt, 500)))
	}
	if stats.Sufficient(n, 950) {
		out.P95Ms = new(millis(w.p95))
	}
	return out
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
	points                         []*result.Event // points ahead of the latest resolved window
	onWindow                       func(Window)
	onEvent                        func(result.Event)
}

func (t *timeline) add(e result.Event) *result.Event {
	if e.Kind == route || e.Kind == unreachable {
		for _, other := range t.events {
			switch {
			case e.Kind == unreachable && other.Kind == route:
				markAfterRoute(&e, other.At)
			case e.Kind == route && other.Kind == unreachable:
				markAfterRoute(other, e.At)
			}
		}
	}
	t.events = append(t.events, &e)
	return &e
}

func markAfterRoute(outage *result.Event, at time.Time) {
	if outage.At.Sub(at).Abs() <= routeSpan {
		if outage.Params == nil {
			outage.Params = map[string]any{}
		}
		outage.Params["after_route"] = true
	}
}

func (t *timeline) point(e result.Event) {
	point := t.add(e)
	t.emit(point)
	i := sort.Search(len(t.windows), func(i int) bool { return t.windows[i].end.After(e.At) })
	if i < len(t.windows) {
		t.windows[i].disturbed = true
		if i < t.baseNext {
			t.baseFirst = max(t.baseFirst, i+1)
		}
	} else {
		t.points = append(t.points, point)
	}
}

func (t *timeline) emit(e *result.Event) {
	if t.onEvent != nil {
		t.onEvent(eventUTC(e))
	}
}

func (t *timeline) observe(w window) {
	var drops uint64
	t.points = slices.DeleteFunc(t.points, func(e *result.Event) bool {
		if e.At.Before(w.end) {
			w.disturbed = true
			if e.Kind == drop && !e.At.Before(w.start) {
				drops++
			}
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
	if t.onWindow != nil {
		t.onWindow(w.record(drops))
	}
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
		d.active = t.add(result.Event{At: t.windows[first].start, Kind: kind, Open: true})
		t.peaks(d, i+1)
		t.emit(d.active)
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
	t.emit(e)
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
