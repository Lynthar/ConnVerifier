package node

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/clock"
	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
	"github.com/Lynthar/ConnVerifier/internal/udpstp"
)

const (
	speedSetupWait = 3 * time.Second       // a set-up test waits this long to be activated
	speedQuiet     = 3 * time.Second       // nothing from the client for this long ends a test
	speedFeedback  = time.Second           // a sender without feedback for this long sends nothing
	speedSkew      = 5                     // seconds a PDU's time may be off this host's clock
	speedSeconds   = 10                    // the longest test
	speedTick      = 10 * time.Millisecond // how often a sending test looks at its clocks
	speedBuffer    = 7 << 20               // the receive buffer asked for, as the client's
)

// speedState is a session's allowance for UDP speed tests (RFC 9946): the key its
// PDUs are signed under, the one test it may have in progress, and what its
// finished tests were.
type speedState struct {
	keyID  uint8
	shared []byte
	ip     netip.Addr // where the session was opened from; its tests come from there
	load   *loadState

	mu      sync.Mutex
	test    *speedTest
	started int
	tests   []protocol.UDPTest
}

func newSpeedState(keyID uint8, secret []byte, load *loadState) *speedState {
	return &speedState{keyID: keyID, shared: protocol.UDPSTPKey(secret), ip: load.ip, load: load}
}

// results returns the session's finished tests, waiting a moment for one that is
// just ending.
func (st *speedState) results() []protocol.UDPTest {
	st.mu.Lock()
	t := st.test
	st.mu.Unlock()
	if t != nil {
		select {
		case <-t.closed:
		case <-time.After(time.Second):
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]protocol.UDPTest(nil), st.tests...)
}

// freeKeyID picks a key ID no live session holds. The caller holds s.mu; sessions
// with load are capped far below 256.
func (s *store) freeKeyID() (uint8, bool) {
	for id := range 256 {
		if s.byKeyID[uint8(id)] == nil {
			return uint8(id), true
		}
	}
	return 0, false
}

// speedSession returns the speed-test state of the live session holding keyID.
func (s *store) speedSession(keyID uint8, now time.Time) *speedState {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byKeyID[keyID]
	if s.closing || sess == nil || !now.Before(sess.expires) {
		return nil
	}
	return sess.speed
}

// speedTest is one test connection: a client address and port from its Setup
// Request to its end.
type speedTest struct {
	s      *server
	st     *speedState
	pc     net.PacketConn
	to     net.Addr
	from   netip.AddrPort
	keys   protocol.UDPSTPKeys
	ipv6   bool
	ctx    context.Context
	cancel context.CancelFunc
	live   chan struct{} // closed when activated
	closed chan struct{} // closed when its result is recorded

	mu       sync.Mutex
	active   bool
	upstream bool
	p        udpstp.Params
	search   *udpstp.Search
	sender   *udpstp.Sender
	receiver *udpstp.Receiver
	start    time.Time
	heard    time.Time // the client's last PDU
	stopping bool
	stopped  time.Time // when it began to stop
	spent    bool
	received uint64
	drops    uint64 // the host's receive drops when an upstream test began
	dropsOK  bool
	sendErrs uint64 // the host's UDP send errors when a downstream test began
	sendOK   bool
	ended    string
}

// serveSpeed takes UDP speed tests on pc until it is closed. A test starts with a
// Setup Request that names a live session's key, verifies under it and comes from
// the address the session was opened from; every later PDU of the test comes from
// the same address and port. Anything else gets no answer.
func (s *server) serveSpeed(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if s.natDatagram(ctx, protocol.NATViaPort, pc, addr, buf[:n], -1) {
			continue
		}
		at := clock.Now()
		from := udpAddrPort(addr)
		s.speedMu.Lock()
		t := s.speedTests[from]
		s.speedMu.Unlock()
		switch b := buf[:n]; {
		case t != nil:
			t.handle(b, at)
		case protocol.UDPSTPID(b) == protocol.UDPSTPSetupID:
			s.speedSetup(ctx, pc, addr, from, b)
		}
	}
}

func recent(unix uint32, now time.Time) bool {
	d := int64(unix) - now.Unix()
	return d >= -speedSkew && d <= speedSkew
}

// speedSetup answers a Setup Request: accepted, it is followed by a Null Request
// and the test waits for its activation on this same port.
func (s *server) speedSetup(ctx context.Context, pc net.PacketConn, addr net.Addr, from netip.AddrPort, b []byte) {
	auth, ok := protocol.UDPSTPSetupAuth(b)
	now := time.Now()
	if !ok {
		return
	}
	st := s.store.speedSession(auth.KeyID, now)
	if st == nil || st.ip != from.Addr() {
		return
	}
	keys := protocol.DeriveUDPSTPKeys(st.shared, auth.UnixTime)
	p, err := protocol.ParseUDPSTPSetup(b, keys.Client)
	if err != nil || p.Response || p.Result != 0 {
		return
	}
	reply := p
	reply.Response, reply.Result, reply.Auth.UnixTime = true, protocol.UDPSTPSetupOK, uint32(now.Unix())
	switch {
	case !recent(auth.UnixTime, now):
		reply.Result = protocol.UDPSTPSetupAuthTime
	case p.Version != protocol.UDPSTPVersion:
		reply.Result, reply.Version = protocol.UDPSTPSetupBadVersion, protocol.UDPSTPVersion
	case auth.Mode != protocol.UDPSTPAuthStatus:
		reply.Result = protocol.UDPSTPSetupBadAuthMode
	case p.Modifier&protocol.UDPSTPJumbo != 0:
		reply.Result = protocol.UDPSTPSetupBadJumbo
	case p.Modifier&protocol.UDPSTPTraditionalMTU != 0:
		reply.Result = protocol.UDPSTPSetupBadMTU
	case p.McCount != 1 || p.McIndex != 0:
		reply.Result = protocol.UDPSTPSetupBadMulti
	}
	if reply.Result == protocol.UDPSTPSetupOK {
		if !s.speedOpen(ctx, st, pc, addr, from, keys) {
			return // a test in progress, or the session has run its number
		}
		reply.TestPort = uint16(s.speedPort)
	}
	out := reply.Marshal(keys.Server)
	pc.WriteTo(out[:], addr)
	if reply.Result == protocol.UDPSTPSetupOK {
		null := protocol.UDPSTPNull{Auth: reply.Auth}.Marshal(keys.Server)
		pc.WriteTo(null[:], addr)
	}
}

func (s *server) speedOpen(ctx context.Context, st *speedState, pc net.PacketConn, addr net.Addr, from netip.AddrPort, keys protocol.UDPSTPKeys) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.test != nil || st.started >= protocol.MaxUDPTests {
		return false
	}
	t := &speedTest{
		s: s, st: st, pc: pc, to: addr, from: from, keys: keys, ipv6: from.Addr().Is6(),
		live: make(chan struct{}), closed: make(chan struct{}),
	}
	t.ctx, t.cancel = context.WithCancel(ctx)
	st.test = t
	st.started++
	s.speedMu.Lock()
	s.speedTests[from] = t
	s.speedMu.Unlock()
	s.wg.Add(1)
	go func() { defer s.wg.Done(); t.run() }()
	return true
}

func (t *speedTest) write(b []byte) error {
	_, err := t.pc.WriteTo(b, t.to)
	return err
}

func (t *speedTest) auth(now time.Time) protocol.UDPSTPAuth {
	return protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus, UnixTime: uint32(now.Unix()), KeyID: t.st.keyID}
}

func (t *speedTest) handle(b []byte, at time.Time) {
	switch protocol.UDPSTPID(b) {
	case protocol.UDPSTPLoadID:
		t.load(b, at)
	case protocol.UDPSTPStatusID:
		t.status(b, at)
	case protocol.UDPSTPActivationID:
		t.activate(b, at)
	}
}

// activate answers a Test Activation Request with the parameters the test will
// use: the client's direction, intervals and duration within bounds, and this
// node's search settings whatever it asked. A fixed rate is never granted.
func (t *speedTest) activate(b []byte, at time.Time) {
	a, err := protocol.ParseUDPSTPActivation(b, t.keys.Client)
	now := time.Now()
	if err != nil || a.Result != 0 || !recent(a.Auth.UnixTime, now) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active || t.ctx.Err() != nil {
		return
	}
	reply := a
	reply.Auth = t.auth(now)
	if a.Command != protocol.UDPSTPUpstream && a.Command != protocol.UDPSTPDownstream {
		reply.Result = protocol.UDPSTPActivationBadParam
		out := reply.Marshal(t.keys.Server)
		t.write(out[:])
		t.cancel()
		return
	}
	p := udpstp.Defaults
	if d := time.Duration(a.TrialInt) * time.Millisecond; d >= 20*time.Millisecond && d <= 250*time.Millisecond {
		p.TrialInt = d
	}
	if d := time.Duration(a.SubIntPeriod) * time.Millisecond; d >= 2*p.TrialInt && d <= 10*time.Second {
		p.SubInt = d
	}
	if a.TestIntTime >= 1 && a.TestIntTime <= speedSeconds {
		p.Duration = time.Duration(a.TestIntTime) * time.Second
	}
	reply.Result = protocol.UDPSTPActivationOK
	reply.LowThresh, reply.UpperThresh = uint16(p.LowThresh), uint16(p.UpperThresh)
	reply.TrialInt, reply.SubIntPeriod = uint16(p.TrialInt.Milliseconds()), uint16(p.SubInt.Milliseconds())
	reply.TestIntTime = uint16(p.Duration / time.Second)
	reply.HighSpeedDelta, reply.SlowAdjThresh, reply.SeqErrThresh = uint8(p.HighSpeedDelta), uint16(p.SlowAdjThresh), uint16(p.SeqErrThresh)
	reply.Index, reply.Modifier, reply.Algorithm, reply.DSCPECN = protocol.UDPSTPDefaultIndex, 0, protocol.UDPSTPAlgorithmB, 0
	reply.UseOneWayDelay, reply.IgnoreOooDup = true, true
	reply.Rate = protocol.UDPSTPRate{}

	t.upstream = a.Command == protocol.UDPSTPUpstream
	t.p, t.search = p, udpstp.NewSearch(p)
	first := t.s.speedTable[0]
	if t.upstream {
		reply.Rate = first
		t.receiver = udpstp.NewReceiver(p)
		t.drops, t.dropsOK = netenv.UDPDrops()
	} else {
		load := t.st.load
		t.sender = udpstp.NewSender(first, t.ipv6, func(n int) int {
			g := load.take(n)
			load.sent.Add(uint64(g))
			return g
		})
		t.sendErrs, t.sendOK = netenv.UDPSendErrors()
	}
	t.active, t.start, t.heard = true, at, at
	out := reply.Marshal(t.keys.Server)
	t.write(out[:])
	close(t.live)
}

// load takes a Load PDU of an upstream test.
func (t *speedTest) load(b []byte, at time.Time) {
	h, err := protocol.ParseUDPSTPLoad(b)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.active || !t.upstream {
		return
	}
	t.heard = at
	if h.Action == protocol.UDPSTPStop2 { // the client confirms the stop, or gives up
		t.cancel()
		return
	}
	g := t.st.load.take(len(b))
	t.st.load.received.Add(uint64(g))
	t.spent = t.spent || g < len(b)
	t.received += uint64(udpstp.IPBytes(len(b), t.ipv6))
	h.Size = uint16(len(b)) // what arrived, whatever the header claims
	t.receiver.Load(h, at)
}

// status takes the client's feedback in a downstream test and moves the rate.
func (t *speedTest) status(b []byte, at time.Time) {
	st, err := protocol.ParseUDPSTPStatus(b, t.keys.Client)
	if err != nil || !recent(st.Auth.UnixTime, time.Now()) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.active || t.upstream {
		return
	}
	t.heard = at
	t.sender.Status(st, at)
	switch {
	case st.Action == protocol.UDPSTPStop2:
		t.cancel()
	case !t.stopping:
		row := t.search.Feedback(udpstp.SeqErrors(st.Trial), udpstp.DelayVar(st.Trial), at)
		t.sender.SetRate(t.s.speedTable[row])
	}
}

// run is the test's own goroutine: it waits for the activation, drives the test
// to its end and records what it was.
func (t *speedTest) run() {
	defer t.close()
	setup := time.NewTimer(speedSetupWait)
	defer setup.Stop()
	select {
	case <-t.ctx.Done():
		return
	case <-t.st.load.ended:
		return
	case <-setup.C:
		t.mu.Lock()
		if !t.active { // activate takes this lock, so it cannot follow
			t.cancel()
		}
		t.mu.Unlock()
		if t.ctx.Err() != nil {
			return
		}
	case <-t.live:
	}
	if t.upstream {
		t.receive()
	} else {
		t.send()
	}
}

// length is how long the test runs before it stops: its time and half a
// sub-interval, so that the last sub-interval, counted from the first feedback,
// completes. The reference implementation allows as much.
func (t *speedTest) length() time.Duration { return t.p.Duration + t.p.SubInt/2 }

func (t *speedTest) finish(why string) {
	t.mu.Lock()
	if t.ended == "" {
		t.ended = why
	}
	t.mu.Unlock()
	t.cancel()
}

// send runs a downstream test: the sender paces Load PDUs on a thread of its own
// while this loop ends the test at its time, steps the rate down when feedback is
// overdue, and silences the sender when none has come for a second.
func (t *speedTest) send() {
	done := make(chan struct{})
	go func() { t.sender.Run(t.ctx, t.write); close(done) }()
	defer func() { <-done }()
	tick := time.NewTicker(speedTick)
	defer tick.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.st.load.ended:
			t.finish(protocol.UDPEndedSession)
			return
		case <-tick.C:
		}
		now := clock.Now()
		t.mu.Lock()
		quiet := now.Sub(t.heard)
		switch {
		case t.stopping:
			quiet = max(quiet, now.Sub(t.stopped)) // a client that never confirms
		case t.sender.Stats().Spent:
			t.stopping, t.stopped, t.ended = true, now, protocol.UDPEndedBudget
		case now.Sub(t.start) >= t.length():
			t.stopping, t.stopped = true, now
			t.sender.Stop(false)
		case quiet > speedFeedback:
			t.sender.SetRate(protocol.UDPSTPRate{})
		default:
			t.sender.SetRate(t.s.speedTable[t.search.Overdue(now)])
		}
		t.mu.Unlock()
		if quiet > speedQuiet {
			t.finish(protocol.UDPEndedTimeout)
			return
		}
	}
}

// receive runs an upstream test: every trial interval it searches on what arrived
// and tells the client the rate to send at next, until the test's time, then says
// stop until the client confirms.
func (t *speedTest) receive() {
	tick := time.NewTicker(t.p.TrialInt)
	defer tick.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-t.st.load.ended:
			t.finish(protocol.UDPEndedSession)
			return
		case <-tick.C:
		}
		now := clock.Now()
		t.mu.Lock()
		quiet := now.Sub(t.heard)
		switch {
		case t.stopping:
			quiet = max(quiet, now.Sub(t.stopped)) // a client that never confirms
		case t.spent:
			t.stopping, t.stopped, t.ended = true, now, protocol.UDPEndedBudget
		case now.Sub(t.start) >= t.length():
			t.stopping, t.stopped = true, now
		}
		st, ok := t.receiver.Status(now)
		if ok {
			if !t.stopping {
				t.search.Feedback(udpstp.SeqErrors(st.Trial), udpstp.DelayVar(st.Trial), now)
			} else {
				st.Action = protocol.UDPSTPStop2
			}
			st.Rate = t.s.speedTable[t.search.Row()]
			st.Auth = t.auth(time.Now())
			out := st.Marshal(t.keys.Server)
			t.write(out[:])
		}
		t.mu.Unlock()
		if quiet > speedQuiet {
			t.finish(protocol.UDPEndedTimeout)
			return
		}
	}
}

// close ends the test for good: its address is free for another, and what it was
// goes to the session's record.
func (t *speedTest) close() {
	t.cancel()
	t.s.speedMu.Lock()
	delete(t.s.speedTests, t.from)
	t.s.speedMu.Unlock()

	t.mu.Lock()
	r := protocol.UDPTest{Upstream: t.upstream, Ended: t.ended}
	active := t.active
	switch {
	case !active:
	case t.upstream:
		r.Received = t.received
		if after, ok := netenv.UDPDrops(); ok && t.dropsOK && after >= t.drops {
			r.Dropped, r.DroppedKnown = after-t.drops, true
		}
	default:
		s := t.sender.Stats()
		r.Offered, r.Sent, r.Refused, r.Late = s.Offered, s.Sent, s.Refused, s.Late
		if after, ok := netenv.UDPSendErrors(); ok && t.sendOK && after >= t.sendErrs {
			r.Refused = max(r.Refused, after-t.sendErrs) // a refusal the sender saw is in the count too
		}
		if s.Spent && r.Ended == "" {
			r.Ended = protocol.UDPEndedBudget
		}
	}
	t.mu.Unlock()

	t.st.mu.Lock()
	if active {
		t.st.tests = append(t.st.tests, r)
	} else {
		t.st.started-- // never activated: not one of the session's tests
	}
	t.st.test = nil
	t.st.mu.Unlock()
	close(t.closed)
}
