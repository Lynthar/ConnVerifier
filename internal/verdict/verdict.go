// Package verdict reads a run's checks and says what a video call, an online game
// and a large download can expect over each node path, or a download to an open
// speed-test server. It measures nothing itself: every value is a metric of the run.
package verdict

import (
	"maps"
	"math"
	"net"
	"slices"

	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/capacity"
	"github.com/Lynthar/ConnVerifier/internal/probe/idle"
	"github.com/Lynthar/ConnVerifier/internal/probe/load"
	"github.com/Lynthar/ConnVerifier/internal/probe/nat"
	"github.com/Lynthar/ConnVerifier/internal/probe/ndt7"
	"github.com/Lynthar/ConnVerifier/internal/probe/webload"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// MethodVersion goes up with any change to a line, a quantity or the rules.
const MethodVersion = 5

// The uses, conditions and components, as results name them.
const (
	VideoCall    = "video_call"
	Gaming       = "gaming"
	BulkDownload = "bulk_download"
	LongLived    = "long_lived"
	Many         = "many_connections"

	Idle   = "idle"   // nothing else uses the line
	Loaded = "loaded" // something else fills it

	Loss        = "loss"
	RoundTrip   = "round_trip"
	ExcessDelay = "excess_delay" // round trip above the path's own minimum
	Download    = "bandwidth.download"
	Upload      = "bandwidth.upload"
	TCPIdle     = "tcp_idle"
	UDPIdle     = "udp_idle"
	TCPConns    = "tcp_connections"
	UDPMappings = "udp_mappings"
	P2PDirect   = "p2p_direct"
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
	bulkGoodput    = line{100, 10}
	tcpIdleTimeout = line{1_800_000, 300_000}
	udpIdleTimeout = line{120_000, 30_000}
	connections    = line{3000, 1000} // TCP connections and UDP mappings alike
	p2pLine        = line{2, 1}       // on p2pSteps: direct with any peer is good, a relay bad
	p2pSteps       = map[string]float64{nat.P2PRelay: 0, nat.P2PIndependentPeers: 1, nat.P2PAny: 2}
)

var loadChecks = []string{load.TCPID, load.QUICID}
var baselineLoadChecks = append([]string{baseline.UDPID}, loadChecks...)
var idleChecks = []string{idle.TCPID, idle.UDPID}
var capacityChecks = []string{capacity.TCPID, capacity.UDPID}
var manyChecks = append([]string{nat.NATID}, capacityChecks...)
var loadPhases = []string{"download", "upload", "bidirectional"}
var openChecks = []string{ndt7.ID, webload.CloudflareID, webload.LibreSpeedID}

const downloadGoodput = "download.goodput"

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

// Uses judges every node path in the order the paths first appear. A family with
// no node TCP download measurement can take its download from an open server.
// Calls and games require a node path.
func Uses(checks []result.Check) []result.Use {
	downloads := openDownloads(checks)
	var paths []*path
	for i := range checks {
		c := &checks[i]
		if c.Path.Node == "" || (!slices.Contains(baselineLoadChecks, c.ID) && !slices.Contains(idleChecks, c.ID) && !slices.Contains(manyChecks, c.ID)) {
			continue
		}
		if c.ID == load.TCPID {
			if _, _, why := value(c, downloadGoodput); why == "" {
				delete(downloads, c.Path.Family)
			}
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
		if p.hasAny(baselineLoadChecks) && !onlyOpenRan(checks, p.family) {
			for _, u := range realtimeUses {
				uses = append(uses, p.use(u.id, p.idle(u), p.loaded(u)))
			}
			if downloads[p.family] == nil {
				uses = append(uses, p.use(BulkDownload, bulk(load.TCPID, p.checks[load.TCPID])))
			}
		}
		if p.hasAny(idleChecks) {
			cs := []result.Component{
				p.idleTimeout(TCPIdle, idle.TCPID, tcpIdleTimeout),
				p.idleTimeout(UDPIdle, idle.UDPID, udpIdleTimeout),
			}
			uses = append(uses, p.use(LongLived, result.Condition{ID: Idle, Status: settle(cs), Components: cs}))
		}
		var many []result.Component
		if p.hasAny(capacityChecks) {
			many = append(many,
				higher(TCPConns, result.UnitCount, connections, capacity.TCPID, "connections.max", p.checks[capacity.TCPID]),
				higher(UDPMappings, result.UnitCount, connections, capacity.UDPID, "mappings.max", p.checks[capacity.UDPID]))
		}
		if p.hasAny([]string{nat.NATID}) {
			many = append(many, p2p(p.checks[nat.NATID]))
		}
		if len(many) > 0 {
			uses = append(uses, p.use(Many, result.Condition{ID: Idle, Status: settle(many), Components: many}))
		}
	}
	for _, family := range slices.Sorted(maps.Keys(downloads)) {
		c := downloads[family]
		source, _ := c.Params["source_class"].(string)
		uses = append(uses, result.Use{
			ID: BulkDownload, MethodVersion: MethodVersion, Node: c.Path.Node, Family: family,
			SourceClass: source, Conditions: []result.Condition{bulk(c.ID, c)},
		})
	}
	return uses
}

// openDownloads picks the first exact download per family in service order, or
// the first lower bound when no service gave an exact value.
func openDownloads(checks []result.Check) map[string]*result.Check {
	best := make(map[string]*result.Check)
	for _, id := range openChecks {
		for i := range checks {
			c := &checks[i]
			if c.ID != id || c.Path.Node == "" {
				continue
			}
			_, bound, why := value(c, downloadGoodput)
			if why != "" {
				continue
			}
			prev := best[c.Path.Family]
			if prev == nil || (!bound && find(prev, downloadGoodput).AtLeast) {
				best[c.Path.Family] = c
			}
		}
	}
	return best
}

func (p *path) hasAny(ids []string) bool {
	return slices.ContainsFunc(ids, func(id string) bool { return p.checks[id] != nil })
}

// onlyOpenRan reports whether open or external checks ran on family and no node check did. A
// node path there holds only skipped checks, whose uses would all be SKIP.
func onlyOpenRan(checks []result.Check, family string) bool {
	ran := false
	for _, c := range checks {
		if c.Path.Family != family || c.Status == result.Skip {
			continue
		}
		if nonNodeServer(c.ID) {
			ran = true
		} else if c.Path.Node != "" {
			return false
		}
	}
	return ran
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
			higher(Download, result.UnitMbps, *u.bandwidth, from, downloadGoodput, p.checks[from]),
			higher(Upload, result.UnitMbps, *u.bandwidth, from, "upload.goodput", p.checks[from]))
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

func bulk(id string, c *result.Check) result.Condition {
	down := higher(Download, result.UnitMbps, bulkGoodput, id, downloadGoodput, c)
	return result.Condition{ID: Idle, Status: down.Status, Components: []result.Component{down}}
}

// lower judges a metric where less is better.
func (p *path) lower(id, unit string, l line, check, metric string) result.Component {
	c := result.Component{ID: id, Unit: unit, Good: l.good, Bad: l.bad, Basis: []result.Ref{{Check: check, Metric: metric}}}
	v, _, st := value(p.checks[check], metric)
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
	v, _, st := value(p.checks[check], metric)
	floor, _, fst := value(p.checks[baseline.UDPID], "rtt.min")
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

// higher judges a quantity where more is better, a goodput or a count. A lower
// bound short of the good line tells nothing: the true value may lie above it.
func higher(id, unit string, l line, checkID, metric string, check *result.Check) result.Component {
	c := result.Component{ID: id, Unit: unit, Good: l.good, Bad: l.bad, Basis: []result.Ref{{Check: checkID, Metric: metric}}}
	v, atLeast, st := value(check, metric)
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

// p2p places the nat check's reading of this end on p2pSteps; a reading that
// does not tell is INVALID.
func p2p(check *result.Check) result.Component {
	c := result.Component{ID: P2PDirect, Unit: result.UnitStep, Good: p2pLine.good, Bad: p2pLine.bad}
	for _, m := range []string{"mapping.varies_by_address", "mapping.varies_by_port", "filter.other_port", "filter.other_address"} {
		c.Basis = append(c.Basis, result.Ref{Check: nat.NATID, Metric: m})
	}
	if _, _, st := value(check, "mapping.answered"); st != "" {
		c.Status = st
		return c
	}
	step, ok := p2pSteps[nat.P2P(check)]
	if !ok {
		c.Status = result.Invalid
		return c
	}
	c.Value = &step
	switch {
	case step >= p2pLine.good:
		c.Status = result.Pass
	case step < p2pLine.bad:
		c.Status = result.Fail
	default:
		c.Status = result.Warn
	}
	return c
}

func (p *path) idleTimeout(id, checkID string, l line) result.Component {
	const survived, lost = "idle.survived", "idle.lost"
	c := result.Component{ID: id, Unit: result.UnitMs, Good: l.good, Bad: l.bad, Basis: []result.Ref{{Check: checkID, Metric: survived}}}
	check := p.checks[checkID]
	lower, atLeast, st := value(check, survived)
	if st != "" {
		c.Status = st
		return c
	}
	c.Value, c.AtLeast = &lower, atLeast
	if upper, _, why := value(check, lost); why == "" {
		c.Upper = &upper
		c.Basis = append(c.Basis, result.Ref{Check: checkID, Metric: lost})
	}
	switch {
	case lower >= l.good:
		c.Status = result.Pass
	case c.Upper != nil && *c.Upper <= l.bad:
		c.Status = result.Fail
	case c.Upper != nil && lower >= l.bad && *c.Upper <= l.good:
		c.Status = result.Warn
	default:
		c.Status = result.Invalid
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
func value(c *result.Check, metric string) (v float64, atLeast bool, why result.Status) {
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
