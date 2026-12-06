// Package udpload is the udp-load check: the maximum IP-layer capacity of the path
// to a node and back (RFC 9097), measured with UDP speed tests (RFC 9946) inside a
// load session. The node searches for the rate in both directions; this end sends
// or receives, and reads the result off what the receiver counted.
package udpload

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/probe/echo"
	"github.com/Lynthar/ConnVerifier/internal/probe/nodeclient"
	"github.com/Lynthar/ConnVerifier/internal/probe/traffic"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/result"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

// ID is the check's ID; MethodVersion goes up with any change to its definitions,
// estimators, validity conditions or status rules.
const (
	ID            = "udp-load"
	MethodVersion = 1
)

const (
	setupWait     = 3 * time.Second // from the Setup Request to the Activation Response
	retryWait     = 3 * time.Second // after no answer, before asking again: the node holds a test this long
	quiet         = 3 * time.Second // nothing from the node for this long ends a test
	feedbackWait  = time.Second     // a sender without feedback for this long sends nothing
	defaultPause  = 2 * time.Second // between the two directions
	recvBuffer    = 7 << 20         // the receive buffer asked for, as quic-load's
	lagPeriod     = 10 * time.Millisecond
	sessionMargin = 10 * time.Second
	maxTestTime   = 60 * time.Second // the longest test a node may make of the one asked for
)

type Config struct {
	// The check command's, given by Use.
	dirMB       int64
	dialTimeout time.Duration
	// Tests replace these; zero means the method's value and netx.
	p         udpstp.Params
	pause     time.Duration
	setupWait time.Duration
	retryWait time.Duration
	quiet     time.Duration
	slipLimit time.Duration
	cpuMax    float64
	dial      nodeclient.DialFunc
	dialUDP   func(ctx context.Context, local netip.AddrPort, address string) (net.Conn, error)
	link      func(ctx context.Context, addr string) traffic.Reader
	drops     func() (uint64, bool)
	sendErrs  func() (uint64, bool)
}

// Use takes the settings the check command's checks share: the most traffic one
// direction may move, in MB, and the dial timeout.
func (cfg *Config) Use(dirMB int64, dialTimeout time.Duration) {
	cfg.dirMB, cfg.dialTimeout = dirMB, dialTimeout
}

func (cfg Config) params() udpstp.Params {
	if cfg.p.Duration > 0 {
		return cfg.p
	}
	return udpstp.Defaults
}

// Traffic is how many megabytes a run may move in both directions together: at
// most, on a line the search never finds the limit of, and on a 1 Gbit/s line.
func (cfg Config) Traffic() (most, gbit int64) {
	climb := func(top int) int64 {
		p, table := cfg.params(), udpstp.Table()
		s := udpstp.NewSearch(p)
		var bits float64
		for t := time.Duration(0); t < p.Duration+p.SubInt/2; t += p.TrialInt {
			bits += udpstp.BitRate(table[min(s.Row(), top)], false) * p.TrialInt.Seconds()
			s.Feedback(0, 0, time.Time{})
		}
		return int64(bits / 8e6)
	}
	most, gbit = 2*climb(udpstp.Rows-1), 2*climb(udpstp.FastRows)
	if cfg.dirMB > 0 {
		most, gbit = min(most, 2*cfg.dirMB), min(gbit, 2*cfg.dirMB)
	}
	return most, gbit
}

func (cfg Config) want() protocol.Limits {
	p := cfg.params()
	most, _ := cfg.Traffic()
	pause := cfg.pause
	if pause <= 0 {
		pause = defaultPause
	}
	stage := 2*(2*setupWait+retryWait+p.Duration+p.SubInt/2+quiet) + pause
	return protocol.Limits{
		Connections: 1, DialRate: 1, IdleTimeoutS: 60, LoadConnections: 1,
		DurationS: int((stage + sessionMargin + time.Second - 1) / time.Second),
		LoadBytes: most * 1e6,
	}
}

func (cfg Config) checkParams() map[string]any {
	p := cfg.params()
	return map[string]any{
		"method":            "RFC 9097 with RFC 9946, algorithm B",
		"test_ms":           p.Duration.Milliseconds(),
		"sub_interval_ms":   p.SubInt.Milliseconds(),
		"feedback_ms":       p.TrialInt.Milliseconds(),
		"low_delay_ms":      int(p.LowThresh),
		"upper_delay_ms":    int(p.UpperThresh),
		"sequence_errors":   int(p.SeqErrThresh),
		"congestion_after":  p.SlowAdjThresh,
		"fast_step_rows":    p.HighSpeedDelta,
		"max_packet_bytes":  udpstp.MaxPacket,
		"flows":             1,
		"direction_mb":      cfg.dirMB,
		"protocol_version":  protocol.UDPSTPVersion,
		"receive_buffer_kb": recvBuffer >> 10,
	}
}

// Run opens a load session for UDP speed tests on the node at the first of inv's
// addresses that answers, runs a downstream test and then an upstream one, and
// returns the udp-load result. earlier holds the checks run before it on the same
// path. It returns an error only when cfg is invalid.
func Run(ctx context.Context, cfg Config, inv protocol.Invite, version string, earlier []result.Check) (c result.Check, err error) {
	if cfg.dirMB < 0 {
		return result.Check{}, errors.New("invalid configuration: negative traffic limit")
	}
	if cfg.slipLimit <= 0 {
		cfg.slipLimit = echo.DefaultSlipLimit
	}
	if cfg.cpuMax <= 0 {
		cfg.cpuMax = 1 - 0.5/float64(runtime.GOMAXPROCS(0)) // half a core short of all of them
	}
	if cfg.pause <= 0 {
		cfg.pause = defaultPause
	}
	if cfg.setupWait <= 0 {
		cfg.setupWait = setupWait
	}
	if cfg.retryWait <= 0 {
		cfg.retryWait = retryWait
	}
	if cfg.quiet <= 0 {
		cfg.quiet = quiet
	}
	if cfg.drops == nil {
		cfg.drops = netenv.UDPDrops
	}
	if cfg.sendErrs == nil {
		cfg.sendErrs = netenv.UDPSendErrors
	}
	real := cfg.dial == nil
	dial := cfg.dial
	if real {
		dial = netx.Dialer(cfg.dialTimeout, 0).DialContext
	}
	var src nodeclient.Sources
	if real { // a replaced dial has no local address worth leaving from
		dial = src.Record(dial)
	}
	dialUDP := cfg.dialUDP
	if dialUDP == nil {
		dialUDP = func(ctx context.Context, local netip.AddrPort, a string) (net.Conn, error) {
			c, err := netx.DialUDPFrom(ctx, local, a)
			if err != nil {
				return nil, err
			}
			netx.SetReadBuffer(c, recvBuffer)
			return c, nil
		}
	}

	start := time.Now()
	c = result.Check{
		ID:            ID,
		MethodVersion: MethodVersion,
		Path:          result.Path{Node: inv.Addrs[0], Family: nodeclient.Family(inv.Addrs[0]), Protocol: "udp"},
		Params:        cfg.checkParams(),
		Metrics:       []result.Metric{},
		Node:          &result.NodeReport{Label: inv.Label},
	}
	defer func() { c.ElapsedMs = time.Since(start).Milliseconds() }()

	sess, err := nodeclient.Open(ctx, inv, dial, cfg.dialTimeout, version, protocol.SessionRequest{Check: protocol.CheckLoad, Transport: protocol.TransportUDP, Want: cfg.want()})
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
	granted := time.Now()
	g, lg := sess.Resp.Granted, sess.Resp.Load
	c.Path.Node, c.Path.Family = sess.Addr, nodeclient.Family(sess.Addr)
	c.Node.Version, c.Node.ObservedAddr = sess.Resp.Node.Version, sess.Resp.ObservedAddr
	c.Node.Granted = &result.Grant{Connections: g.Connections, DialRate: g.DialRate, DurationS: g.DurationS, IdleTimeoutS: g.IdleTimeoutS}
	if lg != nil && lg.Refused == "" {
		c.Node.Granted.LoadBytes, c.Node.Granted.LoadConnections = lg.Bytes, lg.Connections
	}
	c.Node.LoadStart = nodeclient.Load(&sess.Resp.Node)
	stop := func(status result.Status, m result.Message) (result.Check, error) {
		c.Node.LoadEnd = nodeclient.EndLoad(sess.End())
		c.Status = status
		if status == result.Error {
			c.Error = &m
		} else {
			c.Warnings = append(c.Warnings, m)
		}
		return c, nil
	}
	host, _, herr := net.SplitHostPort(sess.Addr)
	switch {
	case lg == nil:
		return stop(result.Unsupported, result.Message{Key: "load.unsupported.node_without_load"})
	case lg.Refused != "":
		return stop(result.Error, result.Message{Key: "load.error.refused_" + lg.Refused, Params: map[string]any{"retry_after_ms": lg.RetryAfterS * 1000}})
	case lg.UDP == nil: // a node without UDP speed tests granted TCP; nothing used it
		return stop(result.Unsupported, result.Message{Key: "udp_load.unsupported.node_without_udp"})
	case herr != nil:
		return stop(result.Error, result.Message{Key: "udp_load.error.address", Params: map[string]any{"error": herr.Error()}})
	case time.Duration(g.DurationS)*time.Second < time.Duration(cfg.want().DurationS)*time.Second-sessionMargin:
		return stop(result.Invalid, result.Message{Key: "load.warning.duration_not_granted", Params: map[string]any{"granted_ms": g.DurationS * 1000}})
	}

	r := &run{
		cfg: cfg, dialUDP: dialUDP, addr: net.JoinHostPort(host, strconv.Itoa(lg.UDP.Port)),
		local: src.Of(sess.Addr), ipv6: c.Path.Family == "ipv6",
		shared: protocol.UDPSTPKey(sess.Secret), keyID: uint8(lg.UDP.KeyID),
		nodeTime: lg.UDP.Time, granted: granted, own: traffic.NewTally(c.Path.Family),
	}
	c.Path.Node = r.addr
	switch {
	case cfg.link != nil:
		r.link = cfg.link(ctx, sess.Addr)
	case real:
		r.link = traffic.LinkTo(ctx, sess.Addr)
	}
	sides := []side{r.test(ctx, false)}
	if ctx.Err() == nil {
		pause(ctx, cfg.pause)
	}
	if ctx.Err() == nil {
		sides = append(sides, r.test(ctx, true))
	} else {
		sides = append(sides, side{upstream: true, ended: endInterrupted, notRun: true})
	}

	end := sess.End()
	c.Node.LoadEnd = nodeclient.EndLoad(end)
	if end != nil && end.Load != nil {
		c.Node.Traffic = &result.Traffic{SentBytes: end.Load.Sent, ReceivedBytes: end.Load.Received, LagTicks: end.Load.LagTicks, LagOver: end.Load.LagOver}
		// A test the node never activated left no record; one whose activation answer
		// was lost left one before the retry's, so a direction's last is its own.
		for i := len(end.Load.UDP) - 1; i >= 0; i-- {
			t := &end.Load.UDP[i]
			for j := range sides {
				if sides[j].upstream == t.Upstream && sides[j].node == nil && sides[j].fail == "" && !sides[j].notRun {
					sides[j].node = t
					break
				}
			}
		}
	}
	evaluate(&c, cfg, sides, answered(earlier, c.Path.Family))
	return c, nil
}

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// answered reports whether the family's idle UDP check got replies from the node:
// then UDP reaches it, and a speed test left unanswered is about its own port.
func answered(earlier []result.Check, family string) bool {
	for _, e := range earlier {
		if e.ID == "udp-baseline" && e.Path.Family == family && (e.Status == result.Pass || e.Status == result.Warn) {
			return true
		}
	}
	return false
}

// How a test ended other than by the node's stop.
const (
	endQuiet       = "quiet"       // the node went silent
	endLate        = "late"        // the node never stopped it
	endInterrupted = "interrupted" // the user stopped the run
	endRate        = "rate"        // the node asked for a rate this end does not send
)

// How a test failed to start.
const (
	failSetup      = "setup"      // no answer to the Setup Request
	failActivation = "activation" // no answer to the Test Activation Request
	failRefused    = "refused"    // the node answered no
	failSocket     = "socket"     // this host gave no socket
)

// side is one direction's test as this end saw it.
type side struct {
	upstream bool
	notRun   bool
	fail     string
	code     int   // the node's refusal
	err      error // why no socket
	p        udpstp.Params
	coerced  bool // the node changed a setting asked for
	subs     []protocol.UDPSTPSubInterval
	// congestedAt is when the search first confirmed congestion, from the first
	// feedback; the sub-intervals are counted from there too.
	congestedAt time.Duration
	congested   bool
	rttMin      uint32
	statusLost  uint32
	sender      udpstp.SenderStats // an upstream test's
	retried     bool               // the first setup or activation got no answer
	ended       string
	recvBuf     int
	recvBufOK   bool
	drops       uint64 // datagrams this host dropped for full buffers during a downstream test
	dropsOK     bool
	lagTicks    uint64
	lagOver     uint64
	cpu         float64
	cpuOK       bool
	other, own  traffic.Bytes
	trafficOK   bool
	node        *protocol.UDPTest
}

type run struct {
	cfg      Config
	dialUDP  func(ctx context.Context, local netip.AddrPort, address string) (net.Conn, error)
	addr     string // the node's UDP speed test port
	local    netip.Addr
	ipv6     bool
	shared   []byte
	keyID    uint8
	nodeTime int64 // the node's clock at the grant
	granted  time.Time
	own      *traffic.Tally
	link     traffic.Reader
}

// unix is the node's clock now, by its reading at the grant: PDUs are stamped with
// it, so a wrong clock on this host does not fail the node's check of their time.
func (r *run) unix() uint32 {
	return uint32(r.nodeTime + int64(time.Since(r.granted)/time.Second))
}

func (r *run) auth() protocol.UDPSTPAuth {
	return protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus, UnixTime: r.unix(), KeyID: r.keyID}
}

// test runs one direction, asking once more, from a new socket, when the setup or
// the activation got no answer: a lost control packet says nothing about the path.
// The second try waits until the node has let the first one go.
func (r *run) test(ctx context.Context, upstream bool) side {
	s := r.attempt(ctx, upstream)
	if s.fail != failSetup && s.fail != failActivation {
		return s
	}
	pause(ctx, r.cfg.retryWait)
	if ctx.Err() != nil {
		return s
	}
	s = r.attempt(ctx, upstream)
	s.retried = true
	return s
}

// attempt runs one direction once: setup, activation, the test, and what this host
// did meanwhile.
func (r *run) attempt(ctx context.Context, upstream bool) (s side) {
	s = side{upstream: upstream, p: r.cfg.params(), rttMin: protocol.UDPSTPNoDelay}
	conn, err := r.dialUDP(ctx, netip.AddrPortFrom(r.local, 0), r.addr)
	if err != nil {
		s.fail, s.err = failSocket, err
		return s
	}
	defer func() { conn.Close() }()
	if pc, ok := conn.(net.PacketConn); ok {
		s.recvBuf, _, s.recvBufOK = netx.UDPBuffers(pc)
	}

	deadline := time.Now().Add(r.cfg.setupWait)
	auth := r.auth()
	keys := protocol.DeriveUDPSTPKeys(r.shared, auth.UnixTime)
	req := protocol.UDPSTPSetup{Version: protocol.UDPSTPVersion, McCount: 1, McIdent: uint16(1 + rand.IntN(0xFFFF)), Upstream: upstream, Auth: auth}.Marshal(keys.Client)
	var setup protocol.UDPSTPSetup
	if !exchange(ctx, conn, req[:], deadline, func(b []byte) bool {
		p, err := protocol.ParseUDPSTPSetup(b, keys.Server)
		setup = p
		return err == nil && p.Response
	}) {
		s.fail = failSetup
		return s
	}
	if setup.Result != protocol.UDPSTPSetupOK {
		s.fail, s.code = failRefused, int(setup.Result)
		return s
	}
	if _, port, _ := net.SplitHostPort(r.addr); strconv.Itoa(int(setup.TestPort)) != port {
		// A server that moves the test to another port expects it from this one.
		host, _, _ := net.SplitHostPort(r.addr)
		from, perr := netip.ParseAddrPort(conn.LocalAddr().String())
		conn.Close()
		if conn, err = r.dialUDP(ctx, from, net.JoinHostPort(host, strconv.Itoa(int(setup.TestPort)))); err != nil || perr != nil {
			s.fail, s.err = failSocket, errors.Join(err, perr)
			conn = noConn{}
			return s
		}
	}

	command := uint8(protocol.UDPSTPDownstream)
	if upstream {
		command = protocol.UDPSTPUpstream
	}
	ask := protocol.UDPSTPActivation{
		Command: command, LowThresh: uint16(s.p.LowThresh), UpperThresh: uint16(s.p.UpperThresh),
		TrialInt: uint16(s.p.TrialInt.Milliseconds()), TestIntTime: uint16(s.p.Duration / time.Second),
		Index: protocol.UDPSTPDefaultIndex, UseOneWayDelay: true, HighSpeedDelta: uint8(s.p.HighSpeedDelta),
		SlowAdjThresh: uint16(s.p.SlowAdjThresh), SeqErrThresh: uint16(s.p.SeqErrThresh), IgnoreOooDup: true,
		Algorithm: protocol.UDPSTPAlgorithmB, SubIntPeriod: uint16(s.p.SubInt.Milliseconds()), Auth: r.auth(),
	}
	areq := ask.Marshal(keys.Client)
	var act protocol.UDPSTPActivation
	if !exchange(ctx, conn, areq[:], deadline, func(b []byte) bool {
		p, err := protocol.ParseUDPSTPActivation(b, keys.Server)
		act = p
		return err == nil && p.Result != 0
	}) {
		s.fail = failActivation
		return s
	}
	got := udpstp.Params{
		LowThresh: uint32(act.LowThresh), UpperThresh: uint32(act.UpperThresh), SeqErrThresh: uint32(act.SeqErrThresh),
		SlowAdjThresh: int(act.SlowAdjThresh), HighSpeedDelta: int(act.HighSpeedDelta),
		TrialInt: time.Duration(act.TrialInt) * time.Millisecond, SubInt: time.Duration(act.SubIntPeriod) * time.Millisecond,
		Duration: time.Duration(act.TestIntTime) * time.Second,
	}
	switch {
	case act.Result != protocol.UDPSTPActivationOK:
		s.fail, s.code = failRefused, 100+int(act.Result)
		return s
	case got.TrialInt < 20*time.Millisecond || got.SubInt < 2*got.TrialInt || got.Duration < got.SubInt || got.Duration > maxTestTime ||
		act.Algorithm != protocol.UDPSTPAlgorithmB || (act.Index != protocol.UDPSTPDefaultIndex && act.Modifier&protocol.UDPSTPStartIndex == 0):
		s.fail, s.code = failRefused, 100 // a test this end does not run: too long, or at a fixed rate
		return s
	}
	s.coerced = got != s.p || !act.UseOneWayDelay || !act.IgnoreOooDup
	s.p = got

	conn = r.own.UDP(conn)
	lag := netenv.StartLag(lagPeriod, r.cfg.slipLimit)
	cpu0, cpuOK := netenv.ProcessCPU()
	drops0, dropsOK := r.cfg.drops()
	sendErrs0, sendOK := r.cfg.sendErrs()
	before := traffic.Take(r.link, r.own)
	began := time.Now()
	if upstream {
		r.up(ctx, conn, keys, act.Rate, &s)
	} else {
		r.down(ctx, conn, keys, &s)
	}
	after := traffic.Take(r.link, r.own)
	s.other, s.own, _, s.trafficOK = traffic.Window(before, after, 0)
	if drops1, ok := r.cfg.drops(); ok && dropsOK && drops1 >= drops0 && !upstream {
		s.drops, s.dropsOK = drops1-drops0, true
	}
	if n, ok := r.cfg.sendErrs(); ok && sendOK && n >= sendErrs0 && upstream {
		s.sender.Refused = max(s.sender.Refused, n-sendErrs0) // a refusal the sender saw is in the count too
	}
	if cpu1, ok := netenv.ProcessCPU(); ok && cpuOK {
		if wall := time.Since(began).Seconds() * float64(runtime.GOMAXPROCS(0)); wall > 0 {
			s.cpu, s.cpuOK = (cpu1-cpu0).Seconds()/wall, true
		}
	}
	s.lagTicks, s.lagOver = lag.Stop()
	return s
}

// noConn stands in for a socket that could not be opened, for the deferred close.
type noConn struct{ net.Conn }

func (noConn) Close() error { return nil }

// exchange sends req and reads until accept takes a datagram, the deadline passes
// or ctx ends. A lost request or answer fails the exchange: it is not sent again.
func exchange(ctx context.Context, conn net.Conn, req []byte, deadline time.Time, accept func([]byte) bool) bool {
	if _, err := conn.Write(req); err != nil {
		return false
	}
	conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		n, err := conn.Read(buf)
		if err != nil {
			return false
		}
		if accept(buf[:n]) {
			return true
		}
	}
	return false
}

// down receives a downstream test: Load PDUs are counted as they arrive, and every
// trial interval the feedback goes back signed. It ends when the node says stop,
// goes silent, or runs past its time.
func (r *run) down(ctx context.Context, conn net.Conn, keys protocol.UDPSTPKeys, s *side) {
	recv, search := udpstp.NewReceiver(s.p), udpstp.NewSearch(s.p)
	stopped := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var once sync.Once
		buf := make([]byte, 2048)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			at := clock.Now()
			h, err := protocol.ParseUDPSTPLoad(buf[:n])
			switch {
			case err != nil:
			case h.Action == protocol.UDPSTPStop2:
				once.Do(func() { close(stopped) })
			default:
				h.Size = uint16(n) // what arrived, whatever the header claims
				recv.Load(h, at)
			}
		}
	}()
	conn.SetReadDeadline(time.Time{})

	start := clock.Now()
	quiet := r.cfg.quiet
	limit := s.p.Duration + s.p.SubInt/2 + quiet
	tick := time.NewTicker(s.p.TrialInt)
	defer tick.Stop()
	var first time.Time
	feedback := func(action uint8) {
		now := clock.Now()
		st, ok := recv.Status(now)
		if !ok {
			return
		}
		if first.IsZero() {
			first = now
		}
		if st.RTTMin != protocol.UDPSTPNoDelay {
			s.rttMin = st.RTTMin
		}
		if action == protocol.UDPSTPTest {
			search.Feedback(udpstp.SeqErrors(st.Trial), udpstp.DelayVar(st.Trial), now)
			if search.Congested() && !s.congested {
				s.congested, s.congestedAt = true, now.Sub(first)
			}
		}
		st.Action, st.Auth = action, r.auth()
		out := st.Marshal(keys.Client)
		conn.Write(out[:])
	}
loop:
	for {
		select {
		case <-ctx.Done():
			s.ended = endInterrupted
			break loop
		case <-stopped:
			feedback(protocol.UDPSTPStop2)
			break loop
		case <-tick.C:
		}
		feedback(protocol.UDPSTPTest)
		now := clock.Now()
		last := recv.LastLoad()
		if last.IsZero() {
			last = start
		}
		switch {
		case now.Sub(last) > quiet:
			s.ended = endQuiet
			break loop
		case now.Sub(start) > limit:
			s.ended = endLate
			break loop
		}
	}
	conn.SetReadDeadline(time.Now())
	wg.Wait()
	s.subs, s.statusLost = recv.SubIntervals(), recv.StatusLost()
	for len(s.subs) > 0 && s.subs[len(s.subs)-1].Datagrams == 0 {
		s.subs = s.subs[:len(s.subs)-1] // the clock ran on after the last Load PDU
	}
}

// up sends an upstream test at the rate the node gives in each Status PDU, and
// keeps the sub-intervals the node reports there. It ends when the node says stop,
// goes silent, runs past its time, or asks for a rate this end does not send.
func (r *run) up(ctx context.Context, conn net.Conn, keys protocol.UDPSTPKeys, rate protocol.UDPSTPRate, s *side) {
	if !udpstp.Valid(rate) {
		s.ended = endRate
		return
	}
	sender, search := udpstp.NewSender(rate, r.ipv6, nil), udpstp.NewSearch(s.p)
	sctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		sender.Run(sctx, func(b []byte) error { _, err := conn.Write(b); return err })
		close(done)
	}()
	defer func() { cancel(); <-done; s.sender = sender.Stats() }()
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	defer stop()

	quiet := r.cfg.quiet
	end := time.Now().Add(s.p.Duration + s.p.SubInt/2 + quiet)
	var first time.Time
	var seen uint32
	heard := time.Now()
	buf := make([]byte, 2048)
	for {
		conn.SetReadDeadline(time.Now().Add(min(feedbackWait, time.Until(end))))
		if ctx.Err() != nil { // the deadline just set may have replaced the one the cancel set
			s.ended = endInterrupted
			return
		}
		n, err := conn.Read(buf)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				s.ended = endInterrupted
			case !time.Now().Before(end):
				s.ended = endLate
			case time.Since(heard) >= quiet:
				s.ended = endQuiet
			default: // a second without feedback: send nothing until some comes
				sender.SetRate(protocol.UDPSTPRate{})
				continue
			}
			return
		}
		at := clock.Now()
		st, err := protocol.ParseUDPSTPStatus(buf[:n], keys.Server)
		if err != nil {
			continue
		}
		heard = time.Now()
		if first.IsZero() {
			first = at
		}
		sender.Status(st, at)
		if st.SubIntSeq > seen {
			seen = st.SubIntSeq
			s.subs = append(s.subs, st.SubInt)
		}
		if st.RTTMin != protocol.UDPSTPNoDelay {
			s.rttMin = st.RTTMin
		}
		switch {
		case st.Action == protocol.UDPSTPStop2:
			sender.Stop(true) // one Load PDU confirms, then the sender is done
			select {
			case <-done:
			case <-time.After(time.Second):
			}
			return
		case !udpstp.Valid(st.Rate):
			s.ended = endRate
			return
		}
		sender.SetRate(st.Rate)
		search.Feedback(udpstp.SeqErrors(st.Trial), udpstp.DelayVar(st.Trial), at)
		if search.Congested() && !s.congested {
			s.congested, s.congestedAt = true, at.Sub(first)
		}
	}
}

func (s side) name() string {
	if s.upstream {
		return "upload"
	}
	return "download"
}

func (s side) String() string {
	return fmt.Sprintf("%s: %d sub-intervals, ended %q", s.name(), len(s.subs), s.ended)
}
