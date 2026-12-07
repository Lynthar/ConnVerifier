// Package load runs the tcp-load and quic-load checks: each loads the path to a
// node until goodput and responsiveness settle (draft-ietf-ippm-responsiveness-09
// §5) in three phases — download, upload, both — over HTTP/2 on TCP or HTTP/3 on
// QUIC, while the baseline's STAMP and echo streams keep running beside the load
// as independent probes.
package load

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/baseline"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/progress"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
)

// Check IDs; quic-load reads tcp-load's result by its ID.
const (
	TCPID  = "tcp-load"
	QUICID = "quic-load"
)

// MethodVersion is both checks' method version: it goes up with any change to
// their definitions, estimators, validity conditions or status rules.
const MethodVersion = 6

// MaxDrain is the longest a load waits for the last phase's queue to drain; checks
// that follow a load on the same line wait as long before they start.
const MaxDrain = 10 * time.Second

const (
	defaultInterval  = time.Second
	defaultPhaseTime = 20 * time.Second
	defaultDirMB     = 25_000 // 10 Gbit/s for a whole phase
	// Between phases the check waits until the independent probes' round trips are
	// back near idle — the last phase's queue has drained — at least minDrain and at
	// most MaxDrain.
	minDrain   = 2 * time.Second
	drainEvery = 250 * time.Millisecond
	// connectTimeout bounds opening a load connection or a foreign probe: TCP and
	// TLS handshakes, or QUIC's, cross the loaded queue, seconds deep on a bloated
	// uplink. The node waits as long for a QUIC handshake.
	connectTimeout = 15 * time.Second
	// quicBuffer is the UDP buffer quic-go asks for; a socket that got less may
	// drop packets of a fast or long path before quic-go reads them.
	quicBuffer     = 7 << 20
	tmax           = 3 * time.Second // independent probes' waiting time, as in the baseline
	sessionMargin  = 10 * time.Second
	probeAllowance = 10_000_000 // bytes the session asks for beyond the phases, for probes
	lagPeriod      = 10 * time.Millisecond
)

type Config struct {
	interval  time.Duration
	phaseTime time.Duration
	dirMB     int64 // per direction of a phase
	// The check command's, given by Use.
	rate        int
	dialTimeout time.Duration
	// Tests replace these; zero means the method's value and netx.
	slipLimit time.Duration
	cpuMax    float64
	dial      nodeclient.DialFunc
	dialUDP   func(ctx context.Context, address string) (net.Conn, error)
	listenUDP func(ctx context.Context) (net.PacketConn, error) // a QUIC connection's socket
	// link reads the interface traffic to the node leaves by; nil means
	// traffic.LinkTo, or no reader at all when dial is replaced.
	link func(ctx context.Context, addr string) traffic.Reader
}

// RegisterFlags binds the load flags to fs; the probe rate and the dial timeout are
// the check command's, given by Use.
func (cfg *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.DurationVar(&cfg.interval, "load-interval", defaultInterval, "interval at which the load check adds a connection and tests for a settled value (the draft's ID)")
	fs.DurationVar(&cfg.phaseTime, "load-time", defaultPhaseTime, "longest each of the three load phases runs")
	fs.Int64Var(&cfg.dirMB, "load-mb", defaultDirMB, "most traffic each direction of a load phase moves, in MB")
}

// Use takes the settings the check command's checks share.
func (cfg *Config) Use(rate int, dialTimeout time.Duration) {
	cfg.rate, cfg.dialTimeout = rate, dialTimeout
}

// DirMB is the most traffic one direction of a load may move, in MB: the limit
// the UDP load takes as its own.
func (cfg Config) DirMB() int64 { return cfg.dirMB }

// Validate reports the first setting that is out of range.
func (cfg Config) Validate() error {
	switch {
	case cfg.interval < 100*time.Millisecond || cfg.interval > 10*time.Second:
		return errors.New("load-interval must be 100ms to 10s")
	case cfg.phaseTime < cfg.interval || cfg.phaseTime > 10*time.Minute:
		return errors.New("load-time must be from load-interval to 10m")
	case cfg.dirMB < 1 || cfg.dirMB > 100_000:
		return errors.New("load-mb must be 1 to 100000")
	}
	return nil
}

// Notice says how much traffic the phases of that many load checks may move at
// most, and at most on a 1 Gbit/s line, for the confirmation before the run.
func (cfg Config) Notice(checks int) result.Message {
	n := int64(checks * directions())
	gbit := min(cfg.dirMB, int64(125*cfg.phaseTime.Seconds())) // 1 Gbit/s is 125 MB/s
	return result.Message{Key: "load.notice", Params: map[string]any{"mb": n * cfg.dirMB, "gbit_mb": n * gbit}}
}

// directions counts the directions of all phases: both at once is two.
func directions() int {
	n := 0
	for _, s := range phases {
		n += s.directions()
	}
	return n
}

func (cfg Config) stage() time.Duration {
	return time.Duration(len(phases))*cfg.phaseTime + time.Duration(len(phases)-1)*MaxDrain
}

func (cfg Config) want() protocol.Limits {
	return protocol.Limits{
		Connections:     1,
		DialRate:        1,
		DurationS:       int(math.Ceil((cfg.stage() + 2*tmax + sessionMargin).Seconds())),
		IdleTimeoutS:    60,
		StampRate:       min(2*cfg.rate, protocol.MaxStampRate),
		LoadBytes:       int64(directions())*cfg.dirMB*1e6 + probeAllowance,
		LoadConnections: 2*mnp + probeHeadroom,
	}
}

func (cfg Config) params() map[string]any {
	return map[string]any{
		"method":             "draft-ietf-ippm-responsiveness-09",
		"interval_ms":        cfg.interval.Milliseconds(),
		"phase_time_ms":      cfg.phaseTime.Milliseconds(),
		"direction_mb":       cfg.dirMB,
		"max_connections":    mnp,
		"probe_pairs_per_s":  mps,
		"probe_rate_per_s":   cfg.rate,
		"moving_average":     mad,
		"tolerance_percent":  sdt * 100,
		"trimmed_mean_keeps": trimKeep * 100,
	}
}

// quicMethod names the quic-load method: the draft's over HTTP/3, its foreign
// responsiveness weighted as §5.3.1.2 does where a handshake part is missing.
const quicMethod = "draft-ietf-ippm-responsiveness-09 (HTTP/3)"

// quicParams are the quic-load parameters: tcp-load's, its method, and the
// quic-go version built in, whose congestion control the result depends on.
func (cfg Config) quicParams(quicGo string) map[string]any {
	p := cfg.params()
	p["method"] = quicMethod
	p["quic_go"] = quicGo
	return p
}

// QUICGoVersion is the quic-go module built into this binary, or "unknown".
func QUICGoVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/quic-go/quic-go" {
				return d.Version
			}
		}
	}
	return "unknown"
}

// Run opens a load session on the node at the first of inv's addresses that
// answers, runs the three phases over TCP and returns the tcp-load result. earlier
// holds the checks run before it on the same path: the idle ones, whose round trips
// the loaded ones are compared with. It returns an error only when cfg is invalid.
func Run(ctx context.Context, cfg Config, inv protocol.Invite, version string, earlier []result.Check) (result.Check, error) {
	return run(ctx, cfg, inv, version, earlier, false)
}

// RunQUIC is Run over HTTP/3: the quic-load result. It follows a tcp-load, so it
// lets that load's queue drain before its first phase, and judges its uploads
// against that tcp-load's when earlier holds it.
func RunQUIC(ctx context.Context, cfg Config, inv protocol.Invite, version string, earlier []result.Check) (result.Check, error) {
	return run(ctx, cfg, inv, version, earlier, true)
}

func run(ctx context.Context, cfg Config, inv protocol.Invite, version string, earlier []result.Check, quic bool) (c result.Check, err error) {
	if err := cfg.Validate(); err != nil {
		return result.Check{}, fmt.Errorf("invalid configuration: %w", err)
	}
	if cfg.slipLimit <= 0 {
		cfg.slipLimit = echo.DefaultSlipLimit
	}
	if cfg.cpuMax <= 0 {
		cfg.cpuMax = 1 - 0.5/float64(runtime.GOMAXPROCS(0)) // half a core short of all of them
	}
	dial := cfg.dial
	if dial == nil {
		dial = netx.Dialer(cfg.dialTimeout, 0).DialContext
	}
	dialUDP := cfg.dialUDP
	if dialUDP == nil {
		dialUDP = func(ctx context.Context, a string) (net.Conn, error) { return netx.DialUDP(ctx, a) }
	}

	id, proto, transport, params := TCPID, "tcp", "", cfg.params()
	if quic {
		id, proto, transport, params = QUICID, "quic", protocol.TransportQUIC, cfg.quicParams(QUICGoVersion())
	}
	start := time.Now()
	c = result.Check{
		ID:            id,
		MethodVersion: MethodVersion,
		Path:          result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0]), Protocol: proto},
		Params:        params,
		Metrics:       []result.Metric{},
		Node:          &result.NodeReport{Label: inv.Label},
	}
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()

	sess, err := nodeclient.Open(ctx, inv, dial, cfg.dialTimeout, version, protocol.SessionRequest{Check: protocol.CheckLoad, Transport: transport, Want: cfg.want()})
	if err != nil {
		var ne *nodeclient.Error
		switch {
		case ctx.Err() != nil: // stopped by the user, not refused by the node
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, result.Message{Key: "load.warning.interrupted"})
		case errors.As(err, &ne):
			nodeclient.Failed(&c, ne)
		default:
			return result.Check{}, err
		}
		return c, nil
	}
	g, lg := sess.Resp.Granted, sess.Resp.Load
	c.Path.Node, c.Path.Family = sess.Addr, nodeclient.Family(sess.Addr)
	c.Node.Version, c.Node.ObservedAddr = sess.Resp.Node.Version, sess.Resp.ObservedAddr
	c.Node.Granted = &result.Grant{Connections: g.Connections, DialRate: g.DialRate, DurationS: g.DurationS, IdleTimeoutS: g.IdleTimeoutS, StampRate: g.StampRate}
	if lg != nil && lg.Refused == "" {
		c.Node.Granted.LoadBytes, c.Node.Granted.LoadConnections = lg.Bytes, lg.Connections
		c.Node.TCPCongestion = lg.TCPCongestion
	}
	c.Node.LoadStart = nodeclient.Load(&sess.Resp.Node)
	switch {
	case lg == nil:
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = result.Unsupported
		c.Warnings = append(c.Warnings, result.Message{Key: "load.unsupported.node_without_load"})
		return c, nil
	case lg.Refused != "":
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = result.Error
		c.Error = &result.Message{Key: "load.error.refused_" + lg.Refused, Params: map[string]any{"retry_after_ms": lg.RetryAfterS * 1000}}
		return c, nil
	case quic && lg.QUIC == nil: // a node without HTTP/3 granted TCP; nothing used it
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = result.Unsupported
		c.Warnings = append(c.Warnings, result.Message{Key: "quic_load.unsupported.node_without_quic"})
		return c, nil
	case time.Duration(g.DurationS)*time.Second < cfg.stage()+2*tmax:
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, result.Message{Key: "load.warning.duration_not_granted", Params: map[string]any{"granted_ms": g.DurationS * 1000}})
		return c, nil
	}

	loadDial := cfg.dial
	if loadDial == nil {
		loadDial = netx.Dialer(connectTimeout, 0).DialContext
	}
	own := traffic.NewTally(c.Path.Family)
	t := &target{addr: sess.Addr, token: protocol.EncodeID(inv.Token[:]), session: sess.Resp.SessionID, pin: inv.Pin, dial: own.Dial(loadDial), timeout: connectTimeout, own: own}
	switch {
	case cfg.link != nil:
		t.link = cfg.link(ctx, sess.Addr)
	case cfg.dial == nil:
		t.link = traffic.LinkTo(ctx, sess.Addr)
	}
	if quic {
		if t.quic, err = quicPathOf(sess.Addr, lg.QUIC.Port, cfg.listenUDP); err != nil {
			c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
			c.Status = result.Error
			c.Error = &result.Message{Key: "quic_load.error.address", Params: map[string]any{"error": err.Error()}}
			return c, nil
		}
		c.Path.Node = t.quic.hostport
	}
	t.rate = progress.Rates(ctx, c.ID, c.Path.Family)
	allowance := min(probeAllowance, lg.Bytes/10)                            // a small grant still leaves the phases most of it
	dirBytes := min(cfg.dirMB*1e6, (lg.Bytes-allowance)/int64(directions())) // a smaller grant shared alike
	limitWhy := stopBudget
	if dirBytes < cfg.dirMB*1e6 {
		limitWhy = stopNodeBudget // the reader asks the node's owner, not -load-mb
	}
	maxConns := max(lg.Connections-probeHeadroom, 2)
	countedUDP := func(ctx context.Context, a string) (net.Conn, error) {
		c, err := dialUDP(ctx, a)
		if err != nil {
			return nil, err
		}
		return own.UDP(c), nil
	}
	probes := startProbes(ctx, cfg, sess, inv, own.Dial(dial), countedUDP)
	base := idleOf(earlier)
	lag := netenv.StartLag(lagPeriod, cfg.slipLimit)
	var results []phaseResult
	for i, spec := range phases {
		var waited time.Duration
		drained := true
		if i > 0 || quic {
			waited, drained = probes.drain(ctx, base)
		}
		if ctx.Err() != nil {
			results = append(results, phaseResult{spec: spec, stopped: stopInterrupted})
			continue
		}
		ticks0, over0 := lag.Counts()
		cpu0, cpuOK := netenv.ProcessCPU()
		r := runPhase(ctx, t, spec, cfg.interval, cfg.phaseTime, int64(spec.directions())*dirBytes, limitWhy, maxConns)
		r.waited, r.drained = waited, drained
		ticks1, over1 := lag.Counts()
		r.lagTicks, r.lagOver = ticks1-ticks0, over1-over0
		if cpu1, ok := netenv.ProcessCPU(); ok && cpuOK {
			r.cpuKnown = true
			r.cpuBusy = (cpu1 - cpu0).Seconds() / (r.end.Sub(r.start).Seconds() * float64(runtime.GOMAXPROCS(0)))
		}
		results = append(results, r)
	}
	lag.Stop()
	ur, tr := probes.finish()
	end := sess.End() // after the load and the probes stopped, so the counts are final
	c.Node.LoadEnd = nodeclient.EndLoad(end)
	var counts *protocol.LoadCounts
	if end != nil {
		counts = end.Load
		if counts != nil {
			c.Node.Traffic = &result.Traffic{SentBytes: counts.Sent, ReceivedBytes: counts.Received, LagTicks: counts.LagTicks, LagOver: counts.LagOver}
		}
	}
	if t.quic != nil {
		probes.notes = append(probes.notes, bufferFacts(&c, t.quic)...)
	}
	if counts != nil {
		senders(results, counts.Download)
	}
	hostTrafficOf(results, own, quic)
	var ref map[string]tcpRef
	if quic {
		ref = tcpRefs(earlier)
	}
	finish(&c, results, ur, tr, probes.notes, counts, base, cfg, t.quic, ref)
	return c, nil
}

// senders gives each phase's download what the node reported its connections of
// that phase sent and sent again.
func senders(results []phaseResult, by map[string]protocol.SenderCounts) {
	for _, r := range results {
		c, ok := by[r.spec.name]
		if !ok {
			continue
		}
		for _, d := range r.dirs {
			if d.down {
				d.sent, d.resent, d.sentKnown = c.Sent, c.Resent, true
			}
		}
	}
}

// quicPathOf is the node's HTTP/3 port on the host of addr, the address the
// session was opened on. listen opens each connection's socket; nil means netx.
func quicPathOf(addr string, port int, listen func(context.Context) (net.PacketConn, error)) (*quicPath, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	ua, err := net.ResolveUDPAddr("udp", hostport)
	if err != nil {
		return nil, err
	}
	if listen == nil {
		listen = func(ctx context.Context) (net.PacketConn, error) { return netx.ListenPacket(ctx, ":0") }
	}
	return &quicPath{hostport: hostport, addr: ua, listen: listen}, nil
}

// bufferFacts reports the smallest UDP buffers the QUIC sockets got, and a note
// when they fell short of what quic-go asks for.
func bufferFacts(c *result.Check, q *quicPath) []result.Message {
	recv, send := q.buffers()
	if recv == 0 && send == 0 {
		return nil
	}
	c.Metrics = append(c.Metrics, result.Bytes("host.udp_receive_buffer", uint64(recv)), result.Bytes("host.udp_send_buffer", uint64(send)))
	if recv >= quicBuffer && send >= quicBuffer {
		return nil
	}
	return []result.Message{msg("quic_load.not_proven.udp_buffer", map[string]any{"wanted_mib": quicBuffer >> 20}, "host.udp_receive_buffer", "host.udp_send_buffer")}
}

// probes are the baseline's two streams, run across the whole load stage on one
// socket each: the node latches a session's first UDP source address, and one
// sequence space keeps a late reply from one phase off the next one's probes.
type probes struct {
	stop   chan struct{}
	wg     sync.WaitGroup
	udp    *echo.UDPRun // nil when it cannot run
	tcp    *echo.TCPRun
	tcpRan bool // set before wg.Done
	start  time.Time
	notes  []result.Message
}

func startProbes(ctx context.Context, cfg Config, sess *nodeclient.Session, inv protocol.Invite, dial nodeclient.DialFunc, dialUDP func(context.Context, string) (net.Conn, error)) *probes {
	p := &probes{stop: make(chan struct{}), tcp: &echo.TCPRun{}, start: time.Now()}
	span := cfg.stage() + time.Second // stop closes it at the stage's real end
	n := int(math.Round(float64(cfg.rate) * span.Seconds()))
	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	udpAddr, hasPort := inv.UDPAddr(sess.Addr)
	switch {
	case !hasPort || sess.Resp.Stamp == nil || sess.Resp.Granted.StampRate < cfg.rate:
		p.notes = append(p.notes, result.Message{Key: "load.not_proven.no_udp_probe"})
	default:
		conn, err := dialUDP(ctx, udpAddr)
		if err != nil {
			p.notes = append(p.notes, result.Message{Key: "load.not_proven.no_udp_probe"})
			break
		}
		offsets := echo.Schedule(n, span, rng)
		p.udp = &echo.UDPRun{}
		p.wg.Go(func() {
			defer conn.Close()
			p.udp.Run(ctx, conn, sess.Secret, sess.Resp.Stamp.SSID, offsets, p.stop, tmax)
		})
	}
	offsets := echo.Schedule(n, span, rng)
	p.wg.Go(func() {
		conn, fail := echo.OpenData(ctx, dial, sess.Addr, sess.ID, sess.Secret, cfg.dialTimeout)
		if fail != nil {
			err := fail.Err
			if err == nil {
				err = errors.New(fail.Reject.Reason.String())
			}
			p.notes = append(p.notes, result.Message{Key: "load.not_proven.no_tcp_probe", Params: map[string]any{"error": err.Error()}})
			return
		}
		defer conn.Close()
		p.tcp.Run(ctx, conn, offsets, p.stop, tmax)
		p.tcpRan = true
	})
	return p
}

// drain waits until the probes' round trips are back near idle, or MaxDrain; it
// returns how long it waited and whether they came back. Without a probe stream
// it waits minDrain.
func (p *probes) drain(ctx context.Context, base idle) (time.Duration, bool) {
	start := time.Now()
	s, ref := &p.tcp.Stream, base.tcpP50
	if p.udp != nil {
		s, ref = &p.udp.Stream, base.udpP50
	}
	t := time.NewTicker(drainEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return time.Since(start), false
		case <-t.C:
		}
		waited := time.Since(start)
		if waited < minDrain {
			continue
		}
		reference := time.Duration(ref * float64(time.Millisecond))
		if reference <= 0 { // no valid baseline: the least this stream has seen
			reference = slices.Min(append(s.RTTs(p.start), time.Hour))
		}
		recent := s.RTTs(time.Now().Add(-time.Second))
		if drainedTo(recent, reference) {
			return waited, true
		}
		if waited >= MaxDrain || (len(recent) == 0 && len(s.RTTs(p.start)) == 0) {
			return waited, len(recent) == 0 && len(s.RTTs(p.start)) == 0
		}
	}
}

// drainedTo reports whether the median of recent round trips is within 10 ms or
// 20% of ref, whichever is more; it needs three of them.
func drainedTo(recent []time.Duration, ref time.Duration) bool {
	if len(recent) < 3 {
		return false
	}
	s := slices.Clone(recent)
	slices.Sort(s)
	return s[len(s)/2] <= ref+max(10*time.Millisecond, ref/5)
}

// finish stops sending, lets the last probes' waiting time pass and returns both
// streams; either is nil when it never ran.
func (p *probes) finish() (*echo.UDPRun, *echo.TCPRun) {
	close(p.stop)
	p.wg.Wait()
	if !p.tcpRan {
		return p.udp, nil
	}
	return p.udp, p.tcp
}

// idle holds the baseline's round-trip quantiles, in ms, from checks that
// measured validly; a zero value is unknown.
type idle struct {
	udpP50, udpP95, tcpP50, tcpP95 float64
}

func idleOf(checks []result.Check) idle {
	var i idle
	for _, c := range checks {
		if c.Status != result.Pass && c.Status != result.Warn {
			continue
		}
		get := func(id string) float64 {
			for _, m := range c.Metrics {
				if m.ID == id && m.Value != nil {
					return *m.Value
				}
			}
			return 0
		}
		switch c.ID {
		case baseline.UDPID:
			i.udpP50, i.udpP95 = get("rtt.p50"), get("rtt.p95")
		case baseline.TCPID:
			i.tcpP50, i.tcpP95 = get("rtt.p50"), get("rtt.p95")
		}
	}
	return i
}
