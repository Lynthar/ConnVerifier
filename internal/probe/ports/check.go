package ports

import (
	"math"
	"slices"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

func msg(key string, params map[string]any, basis ...string) result.Message {
	return result.Message{Key: key, Params: params, Basis: basis}
}

// portList is a message's port list: how many, and which as ranges.
func portList(ps []uint16) map[string]any {
	return map[string]any{"count": len(ps), "ports": ranges(ps)}
}

// outcome is what a finished scan shows of each tested port, by class. udpReturn
// and udpOther split UDP's no-answer ports by what the node saw; udpSplit says
// whether the node's record was read.
type outcome struct {
	open, rewritten, intercepted, refused, noAnswer []uint16
	lostOutbound, lostReturn, otherSource           []uint16
	local, untested                                 []uint16
	udpSplit                                        bool
}

// sortOut files every tested port by its best attempt; seen, when not nil, is
// the node's record of UDP probes: from the session's address, from any other.
func sortOut(r scanResult, seen []byte) outcome {
	var o outcome
	o.udpSplit = seen != nil
	half := len(seen) / 2
	for _, p := range r.tested {
		switch c := r.best[p]; {
		case c == open:
			o.open = append(o.open, p)
		case c == rewritten:
			o.rewritten = append(o.rewritten, p)
		case c == intercepted:
			o.intercepted = append(o.intercepted, p)
		case c == refused:
			o.refused = append(o.refused, p)
		case c == noAnswer && seen != nil && seenAt(seen[:half], p):
			o.lostReturn = append(o.lostReturn, p)
		case c == noAnswer && seen != nil && seenAt(seen[half:], p):
			o.otherSource = append(o.otherSource, p)
		case c == noAnswer && seen != nil:
			o.lostOutbound = append(o.lostOutbound, p)
		case c == noAnswer:
			o.noAnswer = append(o.noAnswer, p)
		case r.local.has(p):
			o.local = append(o.local, p)
		default:
			o.untested = append(o.untested, p)
		}
	}
	return o
}

func seenAt(bitmap []byte, p uint16) bool { return bitmap[p/8]&(0x80>>(p%8)) != 0 }

// notReached are the tested ports a network result says are not usable.
func (o outcome) notReached() int {
	return len(o.rewritten) + len(o.intercepted) + len(o.refused) + len(o.noAnswer) +
		len(o.lostOutbound) + len(o.lostReturn) + len(o.otherSource)
}

// falseBound bounds the ports reported not reached only because every probe to
// them was lost, at the loss rate's Wilson 95% upper bound over the attempts on
// ports that were reached, each try before the answered one being lost.
func falseBound(r scanResult, tested int) float64 {
	var lost, tries uint64
	for _, p := range r.tested {
		if r.best[p].reached() && r.tries != nil {
			tries += uint64(r.tries[p])
			lost += uint64(r.tries[p]) - 1
		}
	}
	if tries == 0 {
		return float64(tested)
	}
	_, p := stats.Wilson(lost, tries)
	return math.Round(float64(tested)*math.Pow(p, float64(max(r.passes, 2)))*1e4) / 1e4
}

// finish turns a scan into c's metrics and messages and applies the status rules.
// excluded are the ports of -ports the node does not receive on.
func finish(c *result.Check, r scanResult, seen []byte, excluded []uint16, shared, interrupted bool) {
	o := sortOut(r, seen)
	tested := len(r.tested) - len(o.local) - len(o.untested)
	c.Metrics = append(c.Metrics,
		result.Count("tested", uint64(tested)),
		result.Count("open", uint64(len(o.open))),
	)
	add := func(id string, ps []uint16) {
		c.Metrics = append(c.Metrics, result.Count(id, uint64(len(ps))))
	}
	if c.ID == TCPID {
		add("rewritten", o.rewritten)
		add("intercepted", o.intercepted)
		add("refused", o.refused)
		add("no_answer", o.noAnswer)
		c.Metrics = append(c.Metrics, result.Count("open_other_addr", uint64(r.otherSrc)))
	} else {
		add("rewritten", o.rewritten)
		add("intercepted", o.intercepted)
		if o.udpSplit {
			add("lost_outbound", o.lostOutbound)
			add("lost_return", o.lostReturn)
			add("other_source", o.otherSource)
		} else {
			add("no_answer", o.noAnswer)
		}
	}
	add("local", o.local)
	add("untested", o.untested)
	add("excluded", excluded)
	c.Metrics = append(c.Metrics, controlMetrics(r)...)
	fb := falseBound(r, tested)
	c.Metrics = append(c.Metrics,
		result.Count("passes", uint64(r.passes)),
		result.Count("pauses", uint64(r.pauses)),
		result.Count("rate_per_s", uint64(r.rate)),
		result.Count("states", uint64(r.states)),
		result.Metric{ID: "false_bound", Unit: result.UnitCount, Value: &fb},
	)

	prefix := c.ID[:3] + "_ports.inference."
	for _, l := range []struct {
		key string
		ps  []uint16
	}{
		{"no_answer", o.noAnswer}, {"refused", o.refused}, {"intercepted", o.intercepted},
		{"rewritten", o.rewritten}, {"lost_outbound", o.lostOutbound}, {"lost_return", o.lostReturn},
		{"other_source", o.otherSource},
	} {
		if len(l.ps) > 0 {
			c.Inferences = append(c.Inferences, msg(prefix+l.key, portList(l.ps), l.key))
		}
	}
	if r.otherSrc > 0 {
		c.Inferences = append(c.Inferences, msg("tcp_ports.inference.open_other_addr", map[string]any{"count": r.otherSrc}, "open_other_addr"))
	}
	if !o.udpSplit && c.ID == UDPID && len(o.noAnswer) > 0 {
		c.NotProven = append(c.NotProven, msg("udp_ports.not_proven.no_record", nil))
	}
	if len(excluded) > 0 {
		c.NotProven = append(c.NotProven, msg("ports.not_proven.excluded", portList(excluded), "excluded"))
	}
	if len(o.local) > 0 {
		p := portList(o.local)
		p["error"] = r.localErr
		c.NotProven = append(c.NotProven, msg("ports.not_proven.local", p, "local"))
	}
	if len(o.untested) > 0 {
		c.NotProven = append(c.NotProven, msg("ports.not_proven.untested", portList(o.untested), "untested"))
	}
	if fb >= 1 && o.notReached() > 0 {
		c.NotProven = append(c.NotProven, msg("ports.not_proven.false_bound", map[string]any{"count": fb}, "false_bound"))
	}
	if c.ID == TCPID && tested > 0 && len(o.refused)*100 >= tested*99 {
		c.NotProven = append(c.NotProven, msg("tcp_ports.not_proven.redirect", nil, "refused"))
	}
	if !shared {
		c.NotProven = append(c.NotProven, msg("ports.not_proven.ephemeral", nil))
	}
	c.NotProven = append(c.NotProven, msg("ports.not_proven.where", nil))
	evaluate(c, r, o, tested, interrupted)
}

func controlMetrics(r scanResult) []result.Metric {
	rtt := slices.Clone(r.controlRTT)
	slices.Sort(rtt)
	m := []result.Metric{
		result.Count("control.sent", r.controlSent),
		result.Count("control.lost", r.controlLost),
		result.Ratio("control.loss", r.controlLost, r.controlSent),
	}
	n := uint64(len(rtt))
	if !stats.Sufficient(n, 500) {
		return append(m, result.Metric{ID: "control.rtt.p50", Unit: result.UnitMs, Samples: n, Insufficient: true})
	}
	return append(m, result.Millis("control.rtt.p50", stats.Quantile(rtt, 500), n))
}

// evaluate applies the status rules that follow a scan, in order (method
// documents, "Status rules"); TestStatusRules mirrors that table.
func evaluate(c *result.Check, r scanResult, o outcome, tested int, interrupted bool) {
	switch {
	case r.aborted:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("ports.warning.aborted", map[string]any{"pauses": r.pauses}, "pauses", "control.loss"))
	case interrupted && tested == 0:
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("ports.warning.interrupted", nil))
	case o.notReached() > 0:
		c.Status = result.Warn
	default:
		c.Status = result.Pass
	}
	if interrupted && tested > 0 {
		c.Warnings = append(c.Warnings, msg("ports.warning.interrupted", nil))
	}
}

// controlFailed is rule 0c: the control port never answered, so no port result
// could be told from this host or the node failing.
func controlFailed(c *result.Check, sent int, last time.Duration) {
	c.Status = result.Error
	c.Error = &result.Message{Key: "ports.error.control", Params: map[string]any{"count": sent, "wait_ms": last.Milliseconds()}}
}
