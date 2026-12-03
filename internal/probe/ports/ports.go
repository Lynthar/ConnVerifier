// Package ports runs the port checks, tcp-ports and udp-ports: from this host,
// which ports of a node a probe can reach and come back from, every port, one
// protocol at a time. Only whether they are reachable; not how well.
package ports

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/stats"
)

// Check IDs.
const (
	TCPID = "tcp-ports"
	UDPID = "udp-ports"
)

// MethodVersion goes up with any change to the probing, a definition, the pacing
// or the status rules.
const MethodVersion = 3

const (
	slots           = 64 // local ports per protocol; also how long one control 5-tuple waits to come back, in control periods
	initialControls = 10
	fdReserve       = 128
	minRate         = 50 // below this a scan of every port takes most of a day
)

// defaultTiming is the pacing of a real scan; tests shorten it.
var defaultTiming = scanConfig{
	slots: slots, control: time.Second, passGap: 10 * time.Second,
	minPasses: 2, maxPasses: 5, maxPaused: time.Minute, maxPauses: 5,
}

// Config holds the port checks' settings.
type Config struct {
	rate, states int
	ports        string
	dialTimeout  time.Duration
	progress     func(id string, p Progress)
	budget       *liveStates // shared by every scan of a run; nil gives each Run its own
	// Tests replace these; nil means real sockets.
	dial        dialFunc
	listenUDP   func(ctx context.Context, local netip.Addr) (net.PacketConn, error)
	controlDial nodeclient.DialFunc
	timing      *scanConfig
}

func (cfg *Config) RegisterFlags(fs *flag.FlagSet) {
	fs.IntVar(&cfg.rate, "rate", 400, "probes per second at most")
	fs.IntVar(&cfg.states, "states", 4000, "connection states the probes may hold on routers on the way at once")
	fs.StringVar(&cfg.ports, "ports", "", "ports to probe, comma-separated, ranges as 1-1024 (default: every port)")
}

// Use gives the checks the command's dial timeout and a progress callback, or nil,
// and one states budget for every Run made with this Config and its copies.
func (cfg *Config) Use(dialTimeout time.Duration, progress func(id string, p Progress)) {
	cfg.dialTimeout, cfg.progress, cfg.budget = dialTimeout, progress, newLiveStates()
}

// Validate reports the first setting that is out of range.
func (cfg Config) Validate() error {
	if cfg.rate < 1 || cfg.rate > protocol.MaxPortRate-2 {
		return fmt.Errorf("-rate must be 1 to %d", protocol.MaxPortRate-2)
	}
	if cfg.states < 16 {
		return errors.New("-states must be at least 16")
	}
	if cfg.dialTimeout <= 0 {
		return errors.New("dial timeout must be positive")
	}
	_, err := parsePorts(cfg.ports)
	return err
}

// Notice says, for the confirmation, what probing ids on families address
// families sends and how long it may take.
func (cfg Config) Notice(ids []string, families int) result.Message {
	set, _ := parsePorts(cfg.ports)
	n := 0
	for p := 1; p <= 65535; p++ {
		if set.has(uint16(p)) {
			n++
		}
	}
	per := func(life time.Duration) float64 { return min(float64(cfg.rate), float64(cfg.states)/life.Seconds()) }
	var typical, longest float64
	for _, id := range ids {
		if id == TCPID {
			typical += float64(n) / per(tcpStateOpen)
			longest += 2 * float64(n) / per(tcpStateSYN)
		} else {
			typical += float64(n) / per(udpState)
			longest += 2 * float64(n) / per(udpState)
		}
	}
	return result.Message{Key: "ports.notice", Params: map[string]any{
		"ports": n, "checks": len(ids), "families": families, "rate": cfg.rate, "states": cfg.states,
		"typical_ms": int64(typical*float64(families)) * 1000, "longest_ms": int64(longest*float64(families)) * 1000,
	}}
}

// Run opens a ports session on the node at the first of inv's addresses that
// answers, which holds one family's addresses, and runs the checks ids name in
// it, TCP before UDP. It returns an error only when cfg is invalid.
func Run(ctx context.Context, cfg Config, inv protocol.Invite, version string, ids []string) ([]result.Check, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	timing := defaultTiming
	if cfg.timing != nil {
		timing = *cfg.timing
	}
	if cfg.budget == nil {
		cfg.budget = newLiveStates()
	}
	cdial := cfg.controlDial
	if cdial == nil {
		cdial = netx.Dialer(cfg.dialTimeout, 0).DialContext
	}
	var src sources
	cdial = src.record(cdial)
	start := time.Now()
	var checks []result.Check
	for _, id := range []string{TCPID, UDPID} {
		if slices.Contains(ids, id) {
			checks = append(checks, newCheck(id, cfg, inv.Addrs[0], inv.Label))
		}
	}
	done := func() []result.Check {
		for i := range checks {
			if checks[i].ElapsedMs == 0 {
				checks[i].ElapsedMs = time.Since(start).Milliseconds()
			}
		}
		return checks
	}
	want := protocol.Limits{Connections: 1, DialRate: 1, IdleTimeoutS: 1, PortRate: cfg.rate + 2}
	sess, err := nodeclient.Open(ctx, inv, cdial, cfg.dialTimeout, version, protocol.SessionRequest{Check: protocol.CheckPorts, Want: want})
	if err != nil {
		var ne *nodeclient.Error
		if !errors.As(err, &ne) {
			return nil, err
		}
		for i := range checks {
			nodeclient.Failed(&checks[i], ne)
		}
		return done(), nil
	}
	for i := range checks {
		c := &checks[i]
		c.Path.Node, c.Path.Family = sess.Addr, nodeclient.Family(sess.Addr)
		g := sess.Resp.Granted
		c.Node.Version = sess.Resp.Node.Version
		c.Node.ObservedAddr = sess.Resp.ObservedAddr
		c.Node.Granted = &result.Grant{Connections: g.Connections, DialRate: g.DialRate, DurationS: g.DurationS, IdleTimeoutS: g.IdleTimeoutS, PortRate: g.PortRate}
		c.Node.LoadStart = nodeclient.Load(&sess.Resp.Node)
	}
	grant := sess.Resp.Ports
	ap, aerr := netip.ParseAddrPort(sess.Addr)
	if grant == nil || aerr != nil {
		end := sess.End()
		for i := range checks {
			checks[i].Node.LoadEnd = nodeclient.EndLoad(end)
			checks[i].Status = result.Unsupported
			checks[i].Warnings = append(checks[i].Warnings, msg("ports.unsupported.node", nil))
		}
		return done(), nil
	}
	rate := min(cfg.rate, sess.Resp.Granted.PortRate-2)
	if rate < 1 {
		rate = 1
	}
	node, local := ap.Addr().Unmap(), src.of(sess.Addr)
	set, _ := parsePorts(cfg.ports)
	key := protocol.PortsKey(sess.Secret)
	for i := range checks {
		c := &checks[i]
		exclude := grant.ExcludeTCP
		if c.ID == UDPID {
			exclude = grant.ExcludeUDP
		}
		tested, excluded := split(set, exclude, uint16(grant.Port))
		c.Params["control_port"] = grant.Port
		scanStart := time.Now()
		if c.ID == TCPID {
			runTCP(ctx, c, cfg, timing, rate, node, local, uint16(grant.Port), sess, key, tested, excluded)
		} else {
			runUDP(ctx, c, cfg, timing, rate, node, local, uint16(grant.Port), sess, key, tested, excluded)
		}
		c.ElapsedMs = time.Since(scanStart).Milliseconds()
	}
	end := sess.End()
	for i := range checks {
		checks[i].Node.LoadEnd = nodeclient.EndLoad(end)
	}
	return done(), nil
}

// sources remembers the local address of the first connection to each address
// dialed. Probes leave from the one the session was opened over: the node reads a
// probe from any other address as one a proxy or a second exit sent.
type sources struct {
	mu sync.Mutex
	m  map[string]netip.Addr
}

// record wraps dial; a connection whose local address is not an IP address fails,
// as probes could not leave from it.
func (s *sources) record(dial nodeclient.DialFunc) nodeclient.DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		la, ok := c.LocalAddr().(*net.TCPAddr)
		if !ok {
			c.Close()
			return nil, fmt.Errorf("local address %v is not TCP", c.LocalAddr())
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.m == nil {
			s.m = map[string]netip.Addr{}
		}
		if _, seen := s.m[address]; !seen {
			s.m[address] = la.AddrPort().Addr().Unmap()
		}
		return c, nil
	}
}

func (s *sources) of(address string) netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[address]
}

// split is the ports of set to probe, and those the node does not receive on.
func split(set portSet, exclude [][2]int, control uint16) (tested, excluded []uint16) {
	var ex portSet
	ex.addRanges(exclude)
	for p := 1; p <= 65535; p++ {
		switch q := uint16(p); {
		case !set.has(q):
		case ex.has(q) || q == control:
			excluded = append(excluded, q)
		default:
			tested = append(tested, q)
		}
	}
	return tested, excluded
}

func newCheck(id string, cfg Config, addr, label string) result.Check {
	proto := "tcp"
	if id == UDPID {
		proto = "udp"
	}
	spec := cfg.ports
	if spec == "" {
		spec = "1-65535"
	}
	return result.Check{
		ID: id, MethodVersion: MethodVersion,
		Path:    result.Path{Node: addr, Family: nodeclient.Family(addr), Protocol: proto},
		Params:  map[string]any{"rate_per_s": cfg.rate, "states": cfg.states, "ports": spec},
		Metrics: []result.Metric{},
		Node:    &result.NodeReport{Label: label},
	}
}

// warmUp sends the first control probes one after another; none answering is
// rule 0c. It returns the round trips of those that did.
func warmUp(ctx context.Context, p prober, control uint16, slots int) []time.Duration {
	var took []time.Duration
	for i := range initialControls {
		start := clock.Now()
		a := p.try(ctx, control, i%slots)
		if a.class == open && !a.again {
			took = append(took, clock.Since(start))
		}
		if !sleepFor(ctx, 100*time.Millisecond) {
			break
		}
	}
	return took
}

func p95(took []time.Duration) time.Duration {
	s := slices.Clone(took)
	slices.Sort(s)
	return stats.Quantile(s, 950)
}

func (cfg Config) progressFor(id string) func(Progress) {
	if cfg.progress == nil {
		return nil
	}
	return func(p Progress) { cfg.progress(id, p) }
}

func runTCP(ctx context.Context, c *result.Check, cfg Config, timing scanConfig, rate int, node, local netip.Addr, control uint16, sess *nodeclient.Session, key []byte, tested, excluded []uint16) {
	dial := cfg.dial
	if dial == nil {
		dial = netxDial
	}
	t := &tcpProber{node: node, id: sess.ID, key: key, pool: newPool(local, timing.slots), dial: dial, dialWait: tcpDialTimeout, replyWait: 2 * time.Second}
	inFlight := rate * 6
	if limit, ok := netenv.FDLimit(); ok && cfg.dial == nil {
		avail := int(min(limit, 1<<20)) - fdReserve
		if rate*4 > avail {
			rate = avail / 4
		}
		inFlight = min(inFlight, avail)
		c.Metrics = append(c.Metrics, result.Count("host.fd_limit", limit))
	}
	if rate < minRate && rate < cfg.rate {
		c.Status = result.Invalid
		c.Warnings = append(c.Warnings, msg("ports.warning.fd_limit", map[string]any{"rate": rate}, "host.fd_limit"))
		return
	}
	took := warmUp(ctx, t, control, timing.slots)
	if len(took) == 0 {
		if ctx.Err() == nil {
			controlFailed(c, initialControls, tcpDialTimeout)
		} else {
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, msg("ports.warning.interrupted", nil))
		}
		return
	}
	t.replyWait = max(2*time.Second, 6*p95(took))
	t.dialWait = dialWait(p95(took) / 2) // an attempt is two round trips: the handshake, the probe and its reply
	timing.rate, timing.states, timing.maxInFlight, timing.progress = rate, cfg.states, inFlight, cfg.progressFor(c.ID)
	r := newScanner(t, control, tested, timing, cfg.budget, rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))).run(ctx)
	finish(c, r, nil, excluded, t.pool.shared(), ctx.Err() != nil)
}

func runUDP(ctx context.Context, c *result.Check, cfg Config, timing scanConfig, rate int, node, local netip.Addr, control uint16, sess *nodeclient.Session, key []byte, tested, excluded []uint16) {
	listen := cfg.listenUDP
	if listen == nil {
		listen = func(ctx context.Context, local netip.Addr) (net.PacketConn, error) {
			return netx.ListenPacket(ctx, netip.AddrPortFrom(local, 0).String())
		}
	}
	var socks []net.PacketConn
	defer func() {
		for _, s := range socks {
			s.Close()
		}
	}()
	for range timing.slots {
		pc, err := listen(ctx, local)
		if err != nil {
			c.Status = result.Error
			c.Error = &result.Message{Key: "udp_ports.error.no_socket", Params: map[string]any{"error": err.Error()}}
			return
		}
		socks = append(socks, pc)
	}
	u := newUDPProber(node, control, sess.ID, key, socks)
	u.wait = 2 * time.Second
	for _, s := range socks {
		go u.read(s)
	}
	took := warmUp(ctx, u, control, timing.slots)
	if len(took) == 0 {
		if ctx.Err() == nil {
			controlFailed(c, initialControls, u.wait)
		} else {
			c.Status = result.Invalid
			c.Warnings = append(c.Warnings, msg("ports.warning.interrupted", nil))
		}
		return
	}
	u.wait = max(time.Second, 3*p95(took))
	timing.rate, timing.states, timing.maxInFlight, timing.progress = rate, cfg.states, rate*4, cfg.progressFor(c.ID)
	r := newScanner(u, control, tested, timing, cfg.budget, rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))).run(ctx)
	sleepFor(ctx, 2*time.Second) // the last replies
	r.best = withLate(r.best, u.lateOpen())
	seen, err := sess.PortsSeen(ctx)
	if err != nil {
		seen = nil
	}
	if f := u.foreign.Load(); f > 0 {
		c.Metrics = append(c.Metrics, result.Count("foreign", f))
	}
	finish(c, r, seen, excluded, true, ctx.Err() != nil)
}

func withLate(best *[65536]class, late []uint16) *[65536]class {
	for _, p := range late {
		best[p] = max(best[p], open)
	}
	return best
}
