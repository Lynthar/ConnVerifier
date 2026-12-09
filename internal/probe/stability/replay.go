package stability

import (
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Replay takes one family's windows in observation order and its last copy of
// each event. It sorts and completes events in place and returns the last observed time.
func Replay(family string, windows []Window, events []result.Event) (result.Check, time.Time) {
	var totals windowTotals
	var end time.Time
	for _, w := range windows {
		totals.add(w.End.Sub(w.Start), w.Invalid, w.Sent, w.Received)
		if w.End.After(end) {
			end = w.End
		}
	}
	slices.SortStableFunc(events, func(a, b result.Event) int { return a.At.Compare(b.At) })
	var routes []time.Time
	for _, e := range events {
		if e.Kind == route {
			routes = append(routes, e.At)
		}
		if until := e.At.Add(time.Duration(e.DurationMs) * time.Millisecond); until.After(end) {
			end = until
		}
	}
	var outageTime time.Duration
	for i := range events {
		e := &events[i]
		switch e.Kind {
		case unreachable, loss, latency:
			if e.DurationMs == 0 {
				e.Open, e.DurationMs = true, end.Sub(e.At).Milliseconds()
			}
		}
		if e.Kind == unreachable {
			// The route change may have been recorded after the last outage update.
			next, _ := slices.BinarySearchFunc(routes, e.At.Add(-routeSpan), time.Time.Compare)
			if next < len(routes) {
				markAfterRoute(e, routes[next])
			}
			// Outages start and recover at window boundaries. Only finalized,
			// valid windows inside the interval contribute to unreachable time.
			until := e.At.Add(time.Duration(e.DurationMs) * time.Millisecond)
			for len(windows) > 0 && windows[0].Start.Before(until) {
				w := windows[0]
				windows = windows[1:]
				if !w.Invalid && !w.Start.Before(e.At) {
					outageTime += w.End.Sub(w.Start)
				}
			}
		}
	}
	counts, _ := eventCounts(events)
	metrics := totals.metrics(counts[unreachable], outageTime)
	if totals.sent > 0 {
		metrics = append(metrics, totals.loss())
	}
	metrics = append(metrics, result.Millis("valid.ms", totals.elapsed-totals.invalidTime, 0))
	metrics = appendChangeMetrics(metrics, counts)
	return result.Check{ID: ID, MethodVersion: MethodVersion, Status: result.Invalid,
		Path: result.Path{Family: family, Protocol: "tcp+udp"}, ElapsedMs: totals.elapsed.Milliseconds(),
		Events: events, Metrics: append(metrics, result.Count("events", uint64(len(events)))),
		Warnings: []result.Message{{Key: "stability.warning.interrupted"}}}, end
}
