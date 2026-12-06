package udpload

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

// The lines the status rules draw.
const (
	minSubs      = 3     // complete sub-intervals a direction needs for a value, and to judge whether it held
	heldShare    = 0.9   // the later sub-intervals' median, of the maximum, below which the maximum did not hold
	sentShare    = 0.95  // of what the rates asked for, below which the sender fell behind
	refusedShare = 0.01  // of the datagrams sent, above which the sender's own system held it back
	dropShare    = 0.001 // of the datagrams received, above which the receiver's own drops count
	otherShare   = 0.10  // other traffic on this host, of the test's own, above which it counts
)

func lagging(late, n uint64) bool { return late*20 > n }

// evaluate turns the two directions into the check's metrics, inferences and
// status. udpAnswers says the idle UDP check reached the node on this family.
func evaluate(c *result.Check, cfg Config, sides []side, udpAnswers bool) {
	header := 28
	if c.Path.Family == "ipv6" {
		header = 48
	}
	var measured, invalid, interrupted, warned, starved bool
	var failure *result.Message
	var lagOver uint64
	for _, s := range sides {
		dir := s.name()
		lagOver += s.lagOver
		if s.retried {
			c.Warnings = append(c.Warnings, result.Message{Key: "udp_load.note.retried", Params: map[string]any{"phase": dir}})
		}
		fail := func(key string, params map[string]any) {
			params["phase"] = dir
			m := result.Message{Key: key, Params: params}
			c.Warnings = append(c.Warnings, m)
			if failure == nil {
				failure = &m
			}
		}
		switch {
		case s.notRun:
			interrupted = true
			continue
		case s.fail == failSetup || s.fail == failActivation:
			fail("udp_load.warning.no_answer."+s.fail, map[string]any{})
			continue
		case s.fail == failRefused:
			fail("udp_load.warning.refused", map[string]any{"code": s.code})
			continue
		case s.fail == failSocket:
			fail("udp_load.warning.socket", map[string]any{"error": s.err.Error()})
			continue
		case len(s.subs) < minSubs && s.ended == endInterrupted:
			interrupted = true
			continue
		case len(s.subs) < minSubs && s.node != nil && s.node.Ended == protocol.UDPEndedBudget:
			starved = true // not the path's doing: the session had no traffic left for it
			c.Warnings = append(c.Warnings, result.Message{Key: "udp_load.warning.budget", Params: map[string]any{"phase": dir}})
			continue
		case len(s.subs) < minSubs:
			invalid = true
			c.Warnings = append(c.Warnings, result.Message{Key: "udp_load.warning.too_short",
				Params: map[string]any{"phase": dir, "count": len(s.subs)}})
			continue
		}
		measured = true
		if direction(c, cfg, s, header) {
			warned = true
		}
		if s.recvBufOK && s.recvBuf < recvBuffer && !s.upstream {
			c.Warnings = append(c.Warnings, result.Message{Key: "udp_load.note.buffer",
				Params: map[string]any{"got_kb": s.recvBuf >> 10, "wanted_kb": recvBuffer >> 10}})
		}
	}
	c.Metrics = append(c.Metrics, result.Count("lag.over_10ms", lagOver))

	switch {
	case measured && (invalid || interrupted || failure != nil || warned || starved):
		c.Status = result.Warn
		if invalid {
			c.Status = result.Invalid
		}
	case measured:
		c.Status = result.Pass
	case interrupted:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, result.Message{Key: "load.warning.interrupted"})
	case invalid || starved:
		c.Status = result.Invalid
	default: // neither direction started
		c.Status = result.Error
		c.Error = &result.Message{Key: strings.Replace(failure.Key, ".warning.", ".error.", 1), Params: failure.Params}
		if strings.HasPrefix(failure.Key, "udp_load.warning.no_answer.") && udpAnswers {
			c.Inferences = append(c.Inferences, result.Message{Key: "udp_load.inference.port_blocked"})
		}
	}
}

// direction adds one measured direction's metrics and inferences to c and reports
// whether anything about it calls for attention.
func direction(c *result.Check, cfg Config, s side, header int) (warned bool) {
	dir, pre := s.name(), s.name()+"."
	rate := func(u protocol.UDPSTPSubInterval) float64 { // IP-layer bits per second
		return float64(u.Bytes+uint64(u.Datagrams)*uint64(header)) * 8e6 / float64(max(u.Micros, 1))
	}
	begins := func(u protocol.UDPSTPSubInterval) time.Duration { // from the first feedback
		return time.Duration(u.AccumMs)*time.Millisecond - time.Duration(u.Micros)*time.Microsecond
	}
	top := 0
	var held []float64
	var datagrams, reordered, duplicated uint64
	for i, u := range s.subs {
		if rate(u) > rate(s.subs[top]) {
			top = i
		}
		if s.congested && begins(u) >= s.congestedAt-time.Millisecond {
			held = append(held, rate(u))
		}
		datagrams += uint64(u.Datagrams)
		reordered += uint64(u.Counts.Reordered)
		duplicated += uint64(u.Counts.Duplicated)
	}
	peak := s.subs[top]
	capacity := result.Mbps(pre+"capacity", rate(peak))

	lower := false
	infer := func(key string, params map[string]any, bound bool, basis ...string) {
		params["phase"] = dir
		c.Inferences = append(c.Inferences, result.Message{Key: key, Params: params, Basis: append([]string{pre + "capacity"}, basis...)})
		lower, warned = lower || bound, true
	}
	var heldMetric *result.Metric
	switch {
	case !s.congested:
		infer("udp_load.inference.no_congestion", map[string]any{}, true)
	case len(held) < minSubs:
		infer("udp_load.inference.late", map[string]any{"count": len(held)}, false, pre+"congested.at")
	default:
		slices.Sort(held)
		median := held[len(held)/2]
		if len(held)%2 == 0 {
			median = (held[len(held)/2-1] + median) / 2
		}
		m := result.Mbps(pre+"capacity.held", median)
		heldMetric = &m
		if median < heldShare*rate(peak) {
			infer("udp_load.inference.not_held", map[string]any{"peak_mbps": round3(*capacity.Value), "held_mbps": round3(*m.Value), "at_ms": begins(peak).Milliseconds()}, false, pre+"capacity.held", pre+"capacity.at")
		}
	}

	// The sender is this host on the way up, the node on the way down.
	sent, who := s.sender, "host"
	if !s.upstream {
		who = "node"
		sent = udpstp.SenderStats{}
		if n := s.node; n != nil {
			sent = udpstp.SenderStats{Offered: n.Offered, Sent: n.Sent, Refused: n.Refused, Late: n.Late}
		}
	}
	if sent.Offered > 0 && (float64(sent.Sent) < sentShare*float64(sent.Offered) || float64(sent.Refused)*udpstp.MaxPacket > refusedShare*float64(sent.Sent)) {
		infer("udp_load.inference.sender_limited."+who, map[string]any{"percent": percent(sent.Sent, sent.Offered), "refused": sent.Refused}, true, pre+"load.sent", pre+"load.offered")
	}
	switch n := s.node; {
	case !s.upstream && s.dropsOK && s.drops > 0 && float64(s.drops) > dropShare*float64(datagrams):
		infer("udp_load.inference.receiver_limited.host", map[string]any{"count": s.drops}, true, pre+"load.dropped")
	case s.upstream && n != nil && n.DroppedKnown && n.Dropped > 0 && float64(n.Dropped) > dropShare*float64(datagrams):
		infer("udp_load.inference.receiver_limited.node", map[string]any{"count": n.Dropped}, true, pre+"load.dropped")
	}
	if lagging(s.lagOver, s.lagTicks) || (s.cpuOK && s.cpu >= cfg.cpuMax) {
		infer("udp_load.inference.host_limited", map[string]any{"count": s.lagOver, "ticks": s.lagTicks}, true, "lag.over_10ms")
	}
	if own, other := s.own.Received, s.other.Received; s.trafficOK {
		if s.upstream {
			own, other = s.own.Sent, s.other.Sent
		}
		if own > 0 && float64(other) > otherShare*float64(own) {
			infer("udp_load.inference.host_traffic", map[string]any{"percent": percent(other, own)}, true)
		}
	}
	switch n := s.node; {
	case n != nil && n.Ended == protocol.UDPEndedBudget:
		infer("udp_load.inference.budget", map[string]any{}, true)
	case s.ended != "":
		infer("udp_load.inference.cut_short."+s.ended, map[string]any{}, true)
	}
	if s.coerced {
		infer("udp_load.inference.params", map[string]any{"test_ms": s.p.Duration.Milliseconds(), "sub_interval_ms": s.p.SubInt.Milliseconds(), "feedback_ms": s.p.TrialInt.Milliseconds()}, false)
	}

	capacity.AtLeast = lower
	c.Metrics = append(c.Metrics, capacity, result.Millis(pre+"capacity.at", begins(peak), 0))
	if heldMetric != nil {
		c.Metrics = append(c.Metrics, *heldMetric)
	}
	c.Metrics = append(c.Metrics, result.Share(pre+"capacity.loss", uint64(peak.Counts.Lost), uint64(peak.Counts.Lost)+uint64(peak.Datagrams)))
	if peak.Counts.DelayVarCount > 0 {
		c.Metrics = append(c.Metrics, result.Millis(pre+"capacity.delay_range", time.Duration(peak.Counts.DelayVarMax)*time.Millisecond, uint64(peak.Counts.DelayVarCount)))
	}
	if s.rttMin != protocol.UDPSTPNoDelay {
		c.Metrics = append(c.Metrics, result.Millis(pre+"rtt.min", time.Duration(s.rttMin)*time.Millisecond, 0))
	}
	if peak.RTTVarMin != protocol.UDPSTPNoDelay {
		c.Metrics = append(c.Metrics, result.Millis(pre+"capacity.rtt_range", time.Duration(peak.RTTVarMax)*time.Millisecond, 0))
	}
	if s.congested {
		c.Metrics = append(c.Metrics, result.Millis(pre+"congested.at", s.congestedAt, 0))
	}
	c.Metrics = append(c.Metrics,
		result.Count(pre+"load.reordered", reordered), result.Count(pre+"load.duplicated", duplicated),
		result.Count(pre+"subintervals", uint64(len(s.subs))))
	if sent.Offered > 0 {
		c.Metrics = append(c.Metrics, result.Bytes(pre+"load.offered", sent.Offered), result.Bytes(pre+"load.sent", sent.Sent))
	}
	switch n := s.node; {
	case !s.upstream && s.dropsOK:
		c.Metrics = append(c.Metrics, result.Count(pre+"load.dropped", s.drops))
	case s.upstream && n != nil && n.DroppedKnown:
		c.Metrics = append(c.Metrics, result.Count(pre+"load.dropped", n.Dropped))
	}
	return warned
}

// round3 is x to three significant digits, as a reader is told a rate.
func round3(x float64) float64 {
	if x <= 0 {
		return 0
	}
	scale := math.Pow(10, 2-math.Floor(math.Log10(x)))
	return math.Round(x*scale) / scale
}

// percent is k of n as a whole percentage.
func percent(k, n uint64) int {
	if n == 0 {
		return 0
	}
	return int(float64(k)*100/float64(n) + 0.5)
}
