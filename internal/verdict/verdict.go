// Package verdict reads a run's checks and says what a video call, an online game
// and a large download can expect over each node path. It measures nothing itself:
// every value it judges is a metric of the run.
package verdict

import (
	"math"
	"net"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// MethodVersion goes up with any change to a line, a quantity or the rules.
const MethodVersion = 1

// The uses, conditions and components, as results name them.
const (
	VideoCall    = "video_call"
	Gaming       = "gaming"
	BulkDownload = "bulk_download"

	Idle   = "idle"   // nothing else uses the line
	Loaded = "loaded" // something else fills it

	Loss        = "loss"
	RoundTrip   = "round_trip"
	ExcessDelay = "excess_delay" // round trip above the path's own minimum
	Download    = "bandwidth.download"
	Upload      = "bandwidth.upload"
)

// line is a quantity's two lines: good or better passes, worse than bad fails.
type line struct{ good, bad float64 }

// realtime holds the lines of a use that sends and receives as it goes. tail is
// the quantile its excess delay is read at; a nil bandwidth is not judged.
type realtime struct {
	id                      string
	loss, roundTrip, excess line
	tail                    string
	bandwidth               *line
}

// The lines, as the method document's table lists them: loss in percent of round
// trips, times in ms, bandwidth in Mbit/s each way.
var (
	realtimeUses = []realtime{
		{id: VideoCall, loss: line{1, 3}, roundTrip: line{70, 200}, excess: line{60, 200}, tail: "p95", bandwidth: &line{4, 1}},
		{id: Gaming, loss: line{0.5, 2}, roundTrip: line{55, 140}, excess: line{30, 100}, tail: "p99"},
	}
	bulkGoodput = line{100, 10}
)

var loadChecks = []string{load.TCPID, load.QUICID}
var loadPhases = []string{"download", "upload", "bidirectional"}

// path is one node and address family, and the checks of a run on it by ID. node
// is the address of the first of them; host is what they have in common.
type path struct {
	node, host, family string
	checks             map[string]*result.Check
}

// hostOf is an address without its port: a node's checks reach it on several.
func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// Uses judges every node path of checks, in the order the paths first appear:
// each use on each path. A run with no check against a node has none.
func Uses(checks []result.Check) []result.Use {
	var paths []*path
	for i := range checks {
		c := &checks[i]
		if c.Path.Node == "" || !judged(c.ID) {
			continue
		}
		var p *path
		for _, q := range paths {
			if q.host == hostOf(c.Path.Node) && q.family == c.Path.Family {
				p = q
			}
		}
		if p == nil {
			p = &path{node: c.Path.Node, host: hostOf(c.Path.Node), family: c.Path.Family, checks: map[string]*result.Check{}}
			paths = append(paths, p)
		}
		p.checks[c.ID] = c
	}
	var uses []result.Use
	for _, p := range paths {
		for _, u := range realtimeUses {
			uses = append(uses, p.use(u.id, p.idle(u), p.loaded(u)))
		}
		uses = append(uses, p.use(BulkDownload, p.bulk()))
	}
	return uses
}

func judged(id string) bool {
	return id == baseline.UDPID || id == load.TCPID || id == load.QUICID
}

func (p *path) use(id string, conds ...result.Condition) result.Use {
	return result.Use{ID: id, MethodVersion: MethodVersion, Node: p.node, Family: p.family, Conditions: conds}
}

// idle judges u on the idle echoes, and its bandwidth on the QUIC load's goodput
// where that load gave one, else on the TCP load's.
func (p *path) idle(u realtime) result.Condition {
	b := baseline.UDPID
	cs := []result.Component{
		p.lower(Loss, result.UnitPercent, u.loss, b, "loss"),
		p.lower(RoundTrip, result.UnitMs, u.roundTrip, b, "rtt.p95"),
		p.lower(ExcessDelay, result.UnitMs, u.excess, b, "pdv."+u.tail),
	}
	if u.bandwidth != nil {
		from := load.TCPID
		if measured(p.checks[load.QUICID]) {
			from = load.QUICID
		}
		cs = append(cs,
			p.higher(Download, *u.bandwidth, from, "download.goodput"),
			p.higher(Upload, *u.bandwidth, from, "upload.goodput"))
	}
	return result.Condition{ID: Idle, Status: settle(cs), Components: cs}
}

// loaded judges u on the echoes of each load phase that ran and returns the worst.
// With no phase to read it is SKIP when no load ran, else INVALID.
func (p *path) loaded(u realtime) result.Condition {
	worst := result.Condition{ID: Loaded, Status: result.Skip, Components: []result.Component{}}
	found := false
	for _, id := range loadChecks {
		c := p.checks[id]
		if !measured(c) {
			if !found && c != nil && c.Status != result.Skip && c.Status != result.Unsupported {
				worst.Status = result.Invalid
			}
			continue
		}
		for _, phase := range loadPhases {
			if find(c, phase+".udp.loss") == nil && find(c, phase+".udp.rtt.p95") == nil {
				continue // the phase did not run
			}
			cs := []result.Component{
				p.lower(Loss, result.UnitPercent, u.loss, id, phase+".udp.loss"),
				p.lower(RoundTrip, result.UnitMs, u.roundTrip, id, phase+".udp.rtt.p95"),
				p.excess(u, id, phase+".udp.rtt."+u.tail),
			}
			cand := result.Condition{ID: Loaded, Status: settle(cs), Check: id, Phase: phase, Components: cs}
			if !found || rank(cand.Status) > rank(worst.Status) {
				worst, found = cand, true
			}
		}
	}
	return worst
}

func (p *path) bulk() result.Condition {
	cs := []result.Component{p.higher(Download, bulkGoodput, load.TCPID, "download.goodput")}
	return result.Condition{ID: Idle, Status: settle(cs), Components: cs}
}

// lower judges a metric where less is better.
func (p *path) lower(id, unit string, l line, check, metric string) result.Component {
	c := result.Component{ID: id, Unit: unit, Good: l.good, Bad: l.bad, Basis: []result.Ref{{Check: check, Metric: metric}}}
	v, _, st := p.value(check, metric)
	if st != "" {
		c.Status = st
		return c
	}
	c.Value, c.Status = &v, below(v, l)
	return c
}

// excess judges a loaded round trip by how far it lies above the idle minimum.
func (p *path) excess(u realtime, check, metric string) result.Component {
	c := result.Component{ID: ExcessDelay, Unit: result.UnitMs, Good: u.excess.good, Bad: u.excess.bad,
		Basis: []result.Ref{{Check: check, Metric: metric}, {Check: baseline.UDPID, Metric: "rtt.min"}}}
	v, _, st := p.value(check, metric)
	floor, _, fst := p.value(baseline.UDPID, "rtt.min")
	switch {
	case st != "":
		c.Status = st
	case fst != "":
		c.Status = fst
	default:
		d := math.Round(max(v-floor, 0)*1e3) / 1e3
		c.Value, c.Status = &d, below(d, u.excess)
	}
	return c
}

// higher judges a goodput, where more is better. A lower bound short of the good
// line tells nothing: the true value may lie above it.
func (p *path) higher(id string, l line, check, metric string) result.Component {
	c := result.Component{ID: id, Unit: result.UnitMbps, Good: l.good, Bad: l.bad, Basis: []result.Ref{{Check: check, Metric: metric}}}
	v, atLeast, st := p.value(check, metric)
	if st != "" {
		c.Status = st
		return c
	}
	c.Value, c.AtLeast = &v, atLeast
	switch {
	case v >= l.good:
		c.Status = result.Pass
	case atLeast:
		c.Status = result.Invalid
	case v < l.bad:
		c.Status = result.Fail
	default:
		c.Status = result.Warn
	}
	return c
}

func below(v float64, l line) result.Status {
	switch {
	case v <= l.good:
		return result.Pass
	case v > l.bad:
		return result.Fail
	}
	return result.Warn
}

// value reads a metric of the path's check. A non-empty status is why there is no
// value: SKIP when the check did not run, INVALID when it has no usable number.
func (p *path) value(check, metric string) (v float64, atLeast bool, why result.Status) {
	c := p.checks[check]
	switch {
	case c == nil || c.Status == result.Skip || c.Status == result.Unsupported:
		return 0, false, result.Skip
	case !measured(c):
		return 0, false, result.Invalid
	}
	m := find(c, metric)
	if m == nil || m.Insufficient || m.Value == nil {
		return 0, false, result.Invalid
	}
	return *m.Value, m.AtLeast, ""
}

// measured reports whether c ended with a measurement that may be judged.
func measured(c *result.Check) bool {
	return c != nil && (c.Status == result.Pass || c.Status == result.Warn)
}

func find(c *result.Check, id string) *result.Metric {
	for i := range c.Metrics {
		if c.Metrics[i].ID == id {
			return &c.Metrics[i]
		}
	}
	return nil
}

// settle is a condition's status from its components: one FAIL fails it; else one
// that could not be told makes it INVALID, or SKIP when none could; else WARN, PASS.
func settle(cs []result.Component) result.Status {
	st, unknown, skipped := result.Pass, 0, 0
	for _, c := range cs {
		switch c.Status {
		case result.Fail:
			return result.Fail
		case result.Invalid:
			unknown++
		case result.Skip:
			skipped++
		case result.Warn:
			st = result.Warn
		}
	}
	switch {
	case skipped == len(cs):
		return result.Skip
	case unknown+skipped > 0:
		return result.Invalid
	}
	return st
}

// rank orders statuses from best to worst for picking the worst load phase.
func rank(s result.Status) int {
	switch s {
	case result.Fail:
		return 3
	case result.Invalid, result.Skip:
		return 2
	case result.Warn:
		return 1
	}
	return 0
}
