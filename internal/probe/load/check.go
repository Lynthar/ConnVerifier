package load

import (
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

func msg(key string, params map[string]any, basis ...string) result.Message {
	return result.Message{Key: key, Params: params, Basis: basis}
}

// beyond reports whether more than 1% of n exceeded a validity limit.
func beyond(k, n uint64) bool { return k*100 > n }

// lagging reports whether more than 5% of a 10 ms timer's n wake-ups were late.
// Calibrated in a virtual machine: unthrottled runs reached 1%, a host held to a
// tenth of a core 11% and more in every phase.
func lagging(late, n uint64) bool { return late*20 > n }

// The quic-load rule on a direction: QUIC's goodput below heldShare of TCP's over
// the same path, with a sender loss below TCP's or above heldRatio times it, means
// something held QUIC that did not hold TCP. A TCP that resent nothing counts as
// having resent one segment: its loss is below that, not known to be zero.
const (
	heldShare = 0.7
	heldRatio = 5
)

// The latency note on a direction: QUIC's goodput below heldShare of TCP's while the
// UDP probe's p50 rose at least offPathRatio times as much as under TCP's load and
// offPathGapMs more. A lighter load meeting a deeper queue is not the path's shared bottleneck.
const (
	offPathRatio = 3
	offPathGapMs = 10
)

// tcpRef is what tcp-load measured in one direction of one phase.
type tcpRef struct {
	bps       float64 // goodput, bit/s
	loss      float64 // sender loss, percent
	sent      uint64  // segments the sender loss is over
	lossKnown bool
	udpInc    float64 // the UDP probe's p50 under load less idle, ms
	incKnown  bool
}

// tcpRefs collects tcp-load's download and upload phases by goodput metric ID from
// checks, which hold the checks run before; one is missing when tcp-load did not measure it.
func tcpRefs(checks []result.Check) map[string]tcpRef {
	ref := make(map[string]tcpRef)
	for _, c := range checks {
		if c.ID != TCPID {
			continue
		}
		get := func(id string) (float64, bool) {
			for _, m := range c.Metrics {
				if m.ID == id && m.Value != nil && !m.Insufficient {
					return *m.Value, true
				}
			}
			return 0, false
		}
		for _, spec := range phases {
			if spec.directions() > 1 {
				continue
			}
			id := goodputIDs(spec)[0]
			if mbps, ok := get(id); ok && mbps > 0 {
				loss, known := get(lossID(id))
				inc, incKnown := get(spec.name + ".udp.rtt.p50.increase")
				ref[id] = tcpRef{bps: mbps * 1e6, loss: loss, sent: samples(c, lossID(id)), lossKnown: known, udpInc: inc, incKnown: incKnown}
			}
		}
	}
	return ref
}

// Goodputs is what tcp-load among checks measured in its download and upload
// phases, Mbit/s; 0 where it did not.
func Goodputs(checks []result.Check) (downMbps, upMbps float64) {
	ref := tcpRefs(checks)
	return ref[goodputIDs(phases[0])[0]].bps / 1e6, ref[goodputIDs(phases[1])[0]].bps / 1e6
}

// samples is the sample count of c's metric id, or 0.
func samples(c result.Check, id string) uint64 {
	for _, m := range c.Metrics {
		if m.ID == id {
			return m.Samples
		}
	}
	return 0
}

// lossID names the sender-loss metric of the direction whose goodput is id.
func lossID(goodputID string) string {
	return strings.Replace(goodputID, ".goodput", ".sender_loss", 1)
}

// quicHeld applies the quic-load rule to p, a phase that loads one direction and
// measured. why, when not empty, names what kept the rule from being applied: the
// suffix of a quic_load.not_proven.quic_held_ message.
func quicHeld(p phaseResult, ref map[string]tcpRef) (fires bool, why string, params map[string]any) {
	d := p.dirs[0]
	t, ok := ref[goodputIDs(p.spec)[0]]
	switch {
	case !d.sentKnown || d.sent == 0:
		return false, "no_counters", nil
	case !ok:
		return false, "no_tcp", nil
	case !t.lossKnown || t.sent == 0:
		return false, "no_counters", nil
	}
	q := 100 * float64(d.resent) / float64(d.sent)
	tcpLoss := t.loss
	if tcpLoss == 0 {
		if tcpLoss = 100 / float64(t.sent); q <= heldRatio*tcpLoss {
			return false, "tcp_lossless", nil
		}
	}
	fires = d.finalBPS < heldShare*t.bps && (q < t.loss || q > heldRatio*tcpLoss)
	return fires, "", map[string]any{"phase": p.spec.name, "quic_mbps": math.Round(d.finalBPS/1e5) / 10,
		"tcp_mbps": math.Round(t.bps/1e5) / 10, "quic_loss": math.Round(q*100) / 100, "tcp_loss": math.Round(t.loss*100) / 100}
}

// queueOffPath reports whether QUIC, carrying bps while its UDP probe's p50 rose
// incMs, met a queue apart from the one TCP met (t); not judged without TCP's rise.
func queueOffPath(bps, incMs float64, t tcpRef) bool {
	if !t.incKnown || t.bps <= 0 {
		return false
	}
	tcp := max(t.udpInc, 0) // a rise below idle is no rise
	return bps < heldShare*t.bps && incMs >= offPathRatio*tcp && incMs-tcp >= offPathGapMs
}

// offPathNote adds the latency note (queueOffPath) for p, a measured phase that
// loads one direction, whose UDP probe's p50 rose incMs.
func offPathNote(c *result.Check, p phaseResult, incMs float64, ref map[string]tcpRef) {
	id := goodputIDs(p.spec)[0]
	t := ref[id]
	if !queueOffPath(p.dirs[0].finalBPS, incMs, t) {
		return
	}
	c.NotProven = append(c.NotProven, msg("quic_load.not_proven.queue_off_path", map[string]any{"phase": p.spec.name,
		"quic_mbps": math.Round(p.dirs[0].finalBPS/1e5) / 10, "tcp_mbps": math.Round(t.bps/1e5) / 10,
		"quic_ms": math.Round(incMs*10) / 10, "tcp_ms": math.Round(t.udpInc*10) / 10}, p.spec.name+".udp.rtt.p50.increase", id))
}

// heldDirections applies the quic-load rule to the measured phases that load one
// direction, by direction name. Not to both at once: each direction's acknowledgements
// queue behind the other's load there, which holds each protocol its own way.
func heldDirections(phases []phaseResult, ref map[string]tcpRef) map[string]bool {
	held := make(map[string]bool)
	for _, p := range phases {
		if p.spec.directions() == 1 && p.ran && p.stopped != stopError {
			held[p.spec.name], _, _ = quicHeld(p, ref)
		}
	}
	return held
}

// dirName names direction i of a phase, download or upload, as goodputIDs orders them.
func dirName(spec phaseSpec, i int) string {
	if spec.down && i == 0 {
		return "download"
	}
	return "upload"
}

// goodputsOf names the goodput metrics of direction dir, one per phase that loads it.
func goodputsOf(dir string) []string {
	var ids []string
	for _, s := range phases {
		for i, id := range goodputIDs(s) {
			if dirName(s, i) == dir {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// bounded reports whether goodput of direction i of p is only a lower bound: it
// never settled, or this host, the node or (for quic-load) whatever held QUIC and
// not TCP in that direction may have held it.
func bounded(p phaseResult, i int, v validity) bool {
	if p.lowerBound(i) || lagging(p.lagOver, p.lagTicks) || v.nodeBehind() || p.busy(i) {
		return true
	}
	return v.quic && v.held[dirName(p.spec, i)]
}

// quantile is the metric for the nearest-rank quantile at perMille of d, or an
// insufficient one.
func quantile(id string, d []time.Duration, perMille int) result.Metric {
	n := uint64(len(d))
	if !stats.Sufficient(n, perMille) {
		return result.Metric{ID: id, Unit: result.UnitMs, Samples: n, Insufficient: true}
	}
	s := slices.Clone(d)
	return result.Millis(id, stats.Quantile(s, perMille), n)
}

// increase is loaded − idle at perMille, when both are known.
func increase(id string, loaded []time.Duration, idleMs float64, perMille int) (result.Metric, bool) {
	n := uint64(len(loaded))
	if idleMs <= 0 || !stats.Sufficient(n, perMille) {
		return result.Metric{}, false
	}
	idle := time.Duration(math.Round(idleMs*1000)) * time.Microsecond
	return result.Millis(id, stats.Quantile(slices.Clone(loaded), perMille)-idle, n), true
}

// windowed is the part of a probe stream sent in [from, to], resolved against tmax.
func windowed(s *echo.Stream, end time.Time, from, to time.Time, slip time.Duration) echo.Outcome {
	var probes []echo.Probe
	index := make(map[int]int)
	for i, p := range s.Probes {
		if !p.Sent.Before(from) && !p.Sent.After(to) {
			index[i] = len(probes)
			probes = append(probes, p)
		}
	}
	var arrivals []int
	for _, i := range s.Arrivals {
		if j, ok := index[i]; ok {
			arrivals = append(arrivals, j)
		}
	}
	return echo.Analyze(probes, arrivals, tmax, slip, end)
}

var probeQuantiles = []struct {
	id       string
	perMille int
}{{"p50", 500}, {"p95", 950}, {"p99", 990}}

// goodputIDs names a phase's goodput metrics in the order of its directions:
// download first, as runPhase opens them.
func goodputIDs(spec phaseSpec) []string {
	if spec.down && spec.up {
		return []string{spec.name + ".goodput.download", spec.name + ".goodput.upload"}
	}
	return []string{spec.name + ".goodput"}
}

// lowerBound reports whether the goodput of p's direction i never settled, so its
// value is a lower bound; one that settled and then swung is not.
func (p phaseResult) lowerBound(i int) bool { return p.gpConf[i] != result.High && !p.unsteady[i] }

// anyLowerBound reports whether a goodput of p never settled.
func (p phaseResult) anyLowerBound() bool {
	for i := range p.gpConf {
		if p.lowerBound(i) {
			return true
		}
	}
	return false
}

// finish turns the phases and the probe streams into the tcp-load result, or the
// quic-load result when q is set; ref is tcp-load's phases for quic-load (tcpRefs).
func finish(c *result.Check, phases []phaseResult, ur *echo.UDPRun, tr *echo.TCPRun, notes []result.Message, counts *protocol.LoadCounts, base idle, cfg Config, q *quicPath, ref map[string]tcpRef) {
	var lagTicks, lagOver, slipped, slipSent uint64
	var cpuMax float64
	// Not one QUIC handshake while STAMP to the same node got answers.
	blocked := q != nil && q.handshakes.Load() == 0 && ur != nil && len(ur.Stream.Arrivals) > 0
	v := validity{node: counts, cpuMax: cfg.cpuMax, quicBlocked: blocked, quic: q != nil, tcp: ref}
	if v.quic {
		v.held = heldDirections(phases, ref)
	}
	for _, p := range phases {
		pre := p.spec.name + "."
		lagTicks += p.lagTicks
		lagOver += p.lagOver
		cpuMax = max(cpuMax, p.cpuBusy)
		measured := p.ran && p.stopped != stopError

		for i, id := range goodputIDs(p.spec) {
			if !measured {
				c.Metrics = append(c.Metrics, result.Metric{ID: id, Unit: result.UnitMbps, Insufficient: true})
				continue
			}
			m := result.Mbps(id, p.dirs[i].finalBPS)
			m.AtLeast = bounded(p, i, v)
			c.Metrics = append(c.Metrics, m)
			if d := p.dirs[i]; d.sentKnown {
				c.Metrics = append(c.Metrics, result.Share(lossID(id), d.resent, d.sent))
			}
		}
		if !p.ran {
			continue
		}
		if measured {
			c.Metrics = append(c.Metrics, p.trafficMetrics()...)
		}
		c.Metrics = append(c.Metrics,
			result.Level(pre+"goodput.confidence", slices.Min(p.gpConf)),
			result.Count(pre+"connections", uint64(p.conns)),
			result.Count(pre+"connect_failures", uint64(p.connFailed)),
			result.Bytes(pre+"bytes", uint64(p.bytes)))
		if p.waited > 0 {
			c.Metrics = append(c.Metrics, result.Millis(pre+"wait", p.waited, 0))
		}
		if !p.drained {
			c.NotProven = append(c.NotProven, msg("load.not_proven.queue_not_drained", map[string]any{"phase": p.spec.name, "wait_ms": p.waited.Milliseconds()}, pre+"wait"))
		}
		if p.foreignFailed > 0 {
			c.NotProven = append(c.NotProven, msg("load.not_proven.foreign_failed", map[string]any{"phase": p.spec.name, "count": p.foreignFailed}, pre+"foreign.failed"))
		}
		if p.rpm.ok && measured {
			c.Metrics = append(c.Metrics, result.RPM(pre+"rpm", p.rpm.rpm, p.rpm.samples))
		} else {
			c.Metrics = append(c.Metrics, result.Metric{ID: pre + "rpm", Unit: result.UnitRPM, Samples: p.rpm.samples, Insufficient: true})
		}
		c.Metrics = append(c.Metrics, result.Level(pre+"rpm.confidence", p.rpmConf))
		for _, kind := range []struct {
			id string
			d  []time.Duration
		}{{"self.", p.self}, {"foreign.", p.foreign}} {
			for _, q := range probeQuantiles[:2] {
				c.Metrics = append(c.Metrics, quantile(pre+kind.id+q.id, kind.d, q.perMille))
			}
		}
		c.Metrics = append(c.Metrics, result.Count(pre+"foreign.failed", uint64(p.foreignFailed)))

		from := p.settledAt
		if from.IsZero() {
			from = p.end.Add(-mad * cfg.interval)
		}
		if ur != nil {
			o := windowed(&ur.Stream, ur.End, from, p.end, cfg.slipLimit)
			slipped, slipSent = slipped+o.Slipped, slipSent+o.Sent
			for _, q := range probeQuantiles {
				c.Metrics = append(c.Metrics, quantile(pre+"udp.rtt."+q.id, o.RTT, q.perMille))
			}
			c.Metrics = append(c.Metrics, result.Ratio(pre+"udp.loss", o.Sent-o.Received, o.Sent))
			for _, x := range []struct {
				q      string
				pm     int
				idleMs float64
			}{{"p50", 500, base.udpP50}, {"p95", 950, base.udpP95}} {
				if m, ok := increase(pre+"udp.rtt."+x.q+".increase", o.RTT, x.idleMs, x.pm); ok {
					c.Metrics = append(c.Metrics, m)
					if x.q == "p50" && v.quic && measured && p.spec.directions() == 1 {
						offPathNote(c, p, *m.Value, v.tcp)
					}
				}
			}
		}
		if tr != nil {
			o := windowed(&tr.Stream, tr.End, from, p.end, cfg.slipLimit)
			slipped, slipSent = slipped+o.Slipped, slipSent+o.Sent
			for _, q := range probeQuantiles {
				c.Metrics = append(c.Metrics, quantile(pre+"tcp.rtt."+q.id, o.RTT, q.perMille))
			}
			for _, x := range []struct {
				q      string
				pm     int
				idleMs float64
			}{{"p50", 500, base.tcpP50}, {"p95", 950, base.tcpP95}} {
				if m, ok := increase(pre+"tcp.rtt."+x.q+".increase", o.RTT, x.idleMs, x.pm); ok {
					c.Metrics = append(c.Metrics, m)
				}
			}
		}
	}
	c.Metrics = append(c.Metrics,
		result.Count("lag.ticks", lagTicks),
		result.Count("lag.over_10ms", lagOver),
		result.Count("send_slip.over_10ms", slipped))
	if cpuMax > 0 {
		v := math.Round(cpuMax*1000) / 10
		c.Metrics = append(c.Metrics, result.Metric{ID: "cpu.busy_max", Unit: result.UnitPercent, Value: &v})
	}
	others := msg("load.not_proven.host_traffic", nil)
	if trafficChecked(phases) {
		others = msg("load.not_proven.network_traffic", nil)
	}
	c.NotProven = append(c.NotProven, msg("load.not_proven.bottleneck_side", nil), others)
	c.NotProven = append(c.NotProven, notes...)
	v.slipped, v.slipSent = slipped, slipSent
	evaluate(c, phases, v)
}

// validity is what the status rules need beyond the phases themselves.
type validity struct {
	slipped, slipSent uint64               // independent probes sent late, of all sent
	node              *protocol.LoadCounts // nil when the session end went unanswered
	cpuMax            float64              // busy share of the available CPU at which this host counts as full
	quicBlocked       bool                 // no QUIC handshake completed while UDP to the node got through
	quic              bool                 // the check is quic-load
	tcp               map[string]tcpRef    // quic-load: tcp-load's download and upload phases (tcpRefs)
	held              map[string]bool      // quic-load: directions something held apart from TCP (heldDirections)
}

// nodeBehind reports whether the node fell behind during the session.
func (v validity) nodeBehind() bool { return v.node != nil && lagging(v.node.LagOver, v.node.LagTicks) }

// evaluate applies the tcp-load and quic-load status rules in order (method
// documents, "Status rules"); TestStatusRules mirrors those tables.
func evaluate(c *result.Check, phases []phaseResult, v validity) {
	ran, aborted := 0, 0
	for _, p := range phases {
		if p.ran {
			ran++
			if p.stopped == stopError {
				aborted++
			}
		}
	}
	switch {
	case ran == 0:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("load.warning.interrupted", nil))
		return
	case aborted == len(phases):
		c.Status = result.Error
		c.Error = &result.Message{Key: "load.error.all_aborted", Params: map[string]any{"error": phases[0].err.Error()}}
		if v.quicBlocked {
			c.Inferences = append(c.Inferences, msg("quic_load.inference.blocked", nil))
		}
		return
	}

	var invalid []result.Message
	for _, p := range phases {
		if !p.ran {
			continue
		}
		if p.capped && p.anyLowerBound() {
			invalid = append(invalid, msg("load.warning.grant_connections", map[string]any{"phase": p.spec.name, "connections": p.conns}, p.spec.name+".connections"))
		}
		if p.cpuKnown && p.cpuBusy >= v.cpuMax {
			c.NotProven = append(c.NotProven, msg("load.not_proven.host_cpu", map[string]any{"phase": p.spec.name, "percent": math.Round(p.cpuBusy * 100)}, "cpu.busy_max"))
		}
	}
	if len(invalid) > 0 {
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, invalid...)
		return
	}

	c.Status = result.Pass
	warn := func(key string, params map[string]any, basis ...string) {
		c.Status = result.Warn
		c.Inferences = append(c.Inferences, msg(key, params, basis...))
	}
	for _, p := range phases {
		name := p.spec.name
		switch {
		case !p.ran || p.stopped == stopInterrupted:
			warn("load.inference.interrupted", map[string]any{"phase": name})
			continue
		case p.stopped == stopError:
			warn("load.inference.aborted", map[string]any{"phase": name, "error": p.err.Error()})
			continue
		}
		if p.connFailed > 0 {
			warn("load.inference.connect_failures", map[string]any{"phase": name, "count": p.connFailed, "timeout_ms": connectTimeout.Milliseconds()}, name+".connect_failures")
		}
		if p.anyLowerBound() {
			warn("load.inference.not_saturated", map[string]any{"phase": name, "why": p.stopped}, name+".goodput.confidence")
		}
		if slices.Contains(p.unsteady, true) {
			warn("load.inference.goodput_unsteady", map[string]any{"phase": name}, name+".goodput.confidence")
		}
		if p.rpmConf != result.High {
			warn("load.inference.rpm_unsettled", map[string]any{"phase": name}, name+".rpm.confidence")
		}
		if p.rpm.ok && p.rpm.rpm < poorRPM {
			warn("load.inference.rpm_poor", map[string]any{"phase": name, "rpm": math.Round(p.rpm.rpm)}, name+".rpm")
		}
		for i := range p.traffic {
			if p.busy(i) {
				h := p.traffic[i]
				warn("load.inference.host_traffic", map[string]any{"phase": name, "direction": dirName(p.spec, i), "percent": percentOf(h.share(p.spec, i)),
					"mbps": math.Round(h.otherBPS(p.spec, i)/1e5) / 10}, shareIDs(p.spec)[i], goodputIDs(p.spec)[i])
			}
		}
		if lagging(p.lagOver, p.lagTicks) {
			warn("load.inference.host_limited", map[string]any{"phase": name, "count": p.lagOver, "ticks": p.lagTicks}, append([]string{"lag.over_10ms"}, goodputIDs(p.spec)...)...)
		}
		if !v.quic || p.spec.directions() > 1 {
			continue // both directions at once follow the phases of one (heldDirections)
		}
		switch fires, why, params := quicHeld(p, v.tcp); {
		case fires:
			id := goodputIDs(p.spec)[0]
			warn("quic_load.inference.quic_held", params, append(goodputsOf(name), lossID(id))...)
		case why != "":
			c.NotProven = append(c.NotProven, msg("quic_load.not_proven.quic_held_"+why, map[string]any{"phase": name}))
		}
	}
	if v.nodeBehind() {
		warn("load.inference.node_limited", map[string]any{"count": v.node.LagOver, "ticks": v.node.LagTicks})
	}
	if beyond(v.slipped, v.slipSent) || slices.ContainsFunc(phases, func(p phaseResult) bool { return p.ran && lagging(p.lagOver, p.lagTicks) }) {
		warn("load.inference.host_latency", nil, "lag.over_10ms", "send_slip.over_10ms")
	}
}

// hostTraffic is what crossed the interface over one direction's goodput window:
// this check's own traffic and the rest (traffic.Window).
type hostTraffic struct {
	ok         bool
	other, own traffic.Bytes
	secs       float64
}

// share is other traffic over this check's own in the direction direction i of
// spec loads.
func (h hostTraffic) share(spec phaseSpec, i int) float64 {
	other, own := h.other.Sent, h.own.Sent
	if dirName(spec, i) == "download" {
		other, own = h.other.Received, h.own.Received
	}
	if own == 0 {
		return 0
	}
	return float64(other) / float64(own)
}

// otherBPS is other traffic in the direction direction i of spec loads, bit/s.
func (h hostTraffic) otherBPS(spec phaseSpec, i int) float64 {
	b := h.other.Sent
	if dirName(spec, i) == "download" {
		b = h.other.Received
	}
	return float64(b) * 8 / h.secs
}

// busy reports whether other traffic on this host in the direction direction i
// loads exceeded traffic.Limit of the check's own: it may have held the goodput.
func (p phaseResult) busy(i int) bool {
	return i < len(p.traffic) && p.traffic[i].ok && p.traffic[i].share(p.spec, i) > traffic.Limit
}

// window is the interval boundaries d's goodput value spans: from where it
// settled, or its last mad intervals.
func (d *direction) window() (from, to int) {
	to = len(d.series)
	if d.settled {
		return d.first, to
	}
	return max(to-mad, 0), to
}

// hostTrafficOf sets what else crossed the interface over each direction's
// goodput window. A download's window counts what the node sent again as this
// check's own (own.Resent); without the node's count it is not judged.
func hostTrafficOf(results []phaseResult, own *traffic.Tally, quic bool) {
	for i := range results {
		r := &results[i]
		if !r.ran {
			continue
		}
		r.traffic = make([]hostTraffic, len(r.dirs))
		for j, d := range r.dirs {
			from, to := d.window()
			if from >= to || to >= len(r.samples) || (d.down && !d.sentKnown) {
				continue
			}
			var resent uint64
			if d.down {
				resent = own.Resent(d.resent, quic)
			}
			o, w, secs, ok := traffic.Window(r.samples[from], r.samples[to], resent)
			r.traffic[j] = hostTraffic{ok: ok, other: o, own: w, secs: secs}
		}
	}
}

// trafficChecked reports whether other traffic on this host was judged in every
// direction of every phase that measured.
func trafficChecked(phases []phaseResult) bool {
	measured := false
	for _, p := range phases {
		if !p.ran || p.stopped == stopError {
			continue
		}
		if len(p.traffic) == 0 {
			return false
		}
		for _, h := range p.traffic {
			if !h.ok {
				return false
			}
		}
		measured = true
	}
	return measured
}

// shareIDs names a phase's other-traffic share metrics as goodputIDs orders them.
func shareIDs(spec phaseSpec) []string {
	ids := goodputIDs(spec)
	for i, id := range ids {
		ids[i] = strings.Replace(id, ".goodput", ".other_traffic.share", 1)
	}
	return ids
}

// trafficMetrics is other traffic on this host in a phase: received over the
// download's window and sent over the upload's (one window when the phase loads one
// direction), and its share of the check's own in each direction loaded.
func (p phaseResult) trafficMetrics() []result.Metric {
	if len(p.traffic) == 0 {
		return nil
	}
	pre := p.spec.name + ".other_traffic."
	rx, tx := p.traffic[0], p.traffic[len(p.traffic)-1]
	var m []result.Metric
	if rx.ok {
		m = append(m, result.Mbps(pre+"received", float64(rx.other.Received)*8/rx.secs))
	}
	if tx.ok {
		m = append(m, result.Mbps(pre+"sent", float64(tx.other.Sent)*8/tx.secs))
	}
	for i, id := range shareIDs(p.spec) {
		if p.traffic[i].ok {
			v := percentOf(p.traffic[i].share(p.spec, i))
			m = append(m, result.Metric{ID: id, Unit: result.UnitPercent, Value: &v})
		}
	}
	return m
}

// percentOf is share as a percentage with one decimal.
func percentOf(share float64) float64 { return math.Round(share*1000) / 10 }
