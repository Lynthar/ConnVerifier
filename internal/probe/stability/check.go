package stability

import (
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

func (t *timeline) check(c *result.Check, elapsed time.Duration, failed uint64) {
	var sent, invalid uint64
	var invalidTime time.Duration
	var rtt []time.Duration
	for _, w := range t.windows {
		if w.invalid {
			invalid++
			invalidTime += w.end.Sub(w.start)
			continue
		}
		sent += w.sent
		rtt = append(rtt, w.rtt...)
	}
	counts := map[string]uint64{}
	longest := map[string]int64{}
	slices.SortStableFunc(t.events, func(a, b *result.Event) int { return a.At.Compare(b.At) })
	for _, e := range t.events {
		c.Events = append(c.Events, eventUTC(e))
		counts[e.Kind]++
		longest[e.Kind] = max(longest[e.Kind], e.DurationMs)
		if e.Kind == drop {
			counts["drops."+e.Params["bucket"].(string)]++
		}
	}
	c.ElapsedMs = elapsed.Milliseconds()
	c.Metrics = []result.Metric{
		result.Count("windows", uint64(len(t.windows))), result.Count("windows.invalid", invalid),
		result.Millis("invalid.ms", invalidTime, 0), result.Count("unreachable.count", counts[unreachable]),
		result.Millis("unreachable.ms", t.unreachableTime, 0), result.Ratio("loss", sent-uint64(len(rtt)), sent),
	}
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
	c.Metrics = append(c.Metrics, base, result.Count("drops", counts[drop]))
	for _, id := range []string{"drops.timeout", "drops.closed", "drops.error", "drops.bad_ack", "drops.node_closed"} {
		c.Metrics = append(c.Metrics, result.Count(id, counts[id]))
	}
	c.Metrics = append(c.Metrics, result.Count("address.changes", counts[address]), result.Count("route.changes", counts[route]),
		result.Count("address.queries.failed", failed), result.Count("events", uint64(len(c.Events))))

	if invalidTime > elapsed/2 {
		c.Status = result.Invalid
		c.Warnings = []result.Message{{Key: "stability.warning.invalid", Params: map[string]any{"invalid_ms": invalidTime.Milliseconds()},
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
