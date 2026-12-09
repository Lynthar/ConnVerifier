package stability

import (
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

type windowTotals struct {
	windows, invalid, sent, received uint64
	elapsed, invalidTime             time.Duration
}

func (s *windowTotals) add(duration time.Duration, invalid bool, sent, received uint64) {
	s.windows++
	s.elapsed += duration
	if invalid {
		s.invalid++
		s.invalidTime += duration
		return
	}
	s.sent += sent
	s.received += received
}

func (s windowTotals) metrics(outages uint64, outageTime time.Duration) []result.Metric {
	return []result.Metric{
		result.Count("windows", s.windows), result.Count("windows.invalid", s.invalid),
		result.Millis("invalid.ms", s.invalidTime, 0), result.Count("unreachable.count", outages),
		result.Millis("unreachable.ms", outageTime, 0),
	}
}

func (s windowTotals) loss() result.Metric { return result.Ratio("loss", s.sent-s.received, s.sent) }

func eventCounts(events []result.Event) (map[string]uint64, map[string]int64) {
	counts := map[string]uint64{}
	longest := map[string]int64{}
	for _, e := range events {
		counts[e.Kind]++
		longest[e.Kind] = max(longest[e.Kind], e.DurationMs)
		if e.Kind == drop {
			if bucket, ok := e.Params["bucket"].(string); ok {
				counts["drops."+bucket]++
			}
		}
	}
	return counts, longest
}

func appendChangeMetrics(metrics []result.Metric, counts map[string]uint64) []result.Metric {
	metrics = append(metrics, result.Count("drops", counts[drop]))
	for _, id := range []string{"drops.timeout", "drops.closed", "drops.error", "drops.bad_ack", "drops.node_closed"} {
		metrics = append(metrics, result.Count(id, counts[id]))
	}
	return append(metrics, result.Count("address.changes", counts[address]), result.Count("route.changes", counts[route]))
}

func (t *timeline) check(c *result.Check, elapsed time.Duration, failed uint64) {
	var totals windowTotals
	var rtt []time.Duration
	for _, w := range t.windows {
		totals.add(w.end.Sub(w.start), w.invalid, w.sent, uint64(len(w.rtt)))
		if !w.invalid {
			rtt = append(rtt, w.rtt...)
		}
	}
	slices.SortStableFunc(t.events, func(a, b *result.Event) int { return a.At.Compare(b.At) })
	for _, e := range t.events {
		c.Events = append(c.Events, eventUTC(e))
	}
	counts, longest := eventCounts(c.Events)
	c.ElapsedMs = elapsed.Milliseconds()
	c.Metrics = append(totals.metrics(counts[unreachable], t.unreachableTime), totals.loss())
	n := uint64(len(rtt))
	for _, q := range []struct {
		id       string
		perMille int
	}{{"rtt.p50", 500}, {"rtt.p95", 950}, {"rtt.p99", 990}} {
		m := result.Metric{ID: q.id, Unit: result.UnitMs, Samples: n, Insufficient: true}
		if stats.Sufficient(n, q.perMille) {
			m = result.Millis(q.id, stats.Quantile(rtt, q.perMille), n)
		}
		c.Metrics = append(c.Metrics, m)
	}
	base := result.Metric{ID: "rtt.baseline", Unit: result.UnitMs, Insufficient: true}
	if t.baselineN > 0 {
		base = result.Millis(base.ID, t.baseline, t.baselineN)
	}
	c.Metrics = appendChangeMetrics(append(c.Metrics, base), counts)
	c.Metrics = append(c.Metrics, result.Count("address.queries.failed", failed), result.Count("events", uint64(len(c.Events))))

	if totals.invalidTime > elapsed/2 {
		c.Status = result.Invalid
		c.Warnings = []result.Message{{Key: "stability.warning.invalid", Params: map[string]any{"invalid_ms": totals.invalidTime.Milliseconds()},
			Basis: []string{"invalid.ms"}}}
		return
	}
	c.Status = result.Pass
	for _, kind := range []string{unreachable, drop, loss, latency} {
		if counts[kind] > 0 {
			c.Status = result.Warn
			c.Inferences = append(c.Inferences, result.Message{Key: "stability.inference." + kind,
				Params: map[string]any{"count": counts[kind], "longest_ms": longest[kind]}})
		}
	}
	if c.Status == result.Pass && counts[address]+counts[route] > 0 {
		c.Inferences = append(c.Inferences, result.Message{Key: "stability.inference.changes",
			Params: map[string]any{"addresses": counts[address], "routes": counts[route]}, Basis: []string{"address.changes", "route.changes"}})
	}
}
