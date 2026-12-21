package node

import (
	"crypto/rand"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// bucket is a token bucket refilled by elapsed time. Callers hold the lock of
// whatever owns it.
type bucket struct {
	tokens, rate, burst float64
	last                time.Time
}

func newBucket(rate, burst float64, now time.Time) bucket {
	return bucket{tokens: burst, rate: rate, burst: burst, last: now}
}

func (b *bucket) allow(now time.Time) bool {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// dataConn is one admitted data-plane connection. Writes are serialized because
// the session's expiry may send CLOSE while the connection's own loop sends PONG.
type dataConn struct {
	conn     net.Conn
	wmu      sync.Mutex
	heard    atomic.Int64 // UnixNano of its admission or its latest frame
	replaced atomic.Bool
	idle     *protocol.TCPIdle // guarded by store.mu
}

// replace has the connection's own goroutine send CLOSE(replaced) and end it: a
// write from here could wait on a peer that stopped reading. The flag goes first,
// as serveData checks it after setting each read deadline.
func (c *dataConn) replace() {
	c.replaced.Store(true)
	c.conn.SetReadDeadline(time.Now())
}

func (c *dataConn) send(f protocol.Frame) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return protocol.WriteFrame(c.conn, f)
}

type session struct {
	id          [16]byte
	secret      []byte
	invite      string     // token hash of the invite that created it
	ip          netip.Addr // source of the session's control connection
	check       string
	granted     protocol.Limits
	expires     time.Time
	dials       bucket
	conns       map[*dataConn]struct{} // live; guarded by store.mu
	stamp       *stampState            // nil unless granted STAMP or udp-capacity echo
	idle        *idleState             // stability sessions only
	load        *loadState             // nil unless granted load
	loadAns     *protocol.LoadGrant    // what to answer about load; nil when not asked or not offered
	ports       *portsState            // nil unless granted port probes
	speed       *speedState            // nil unless its load is UDP speed tests
	nat         *natState              // nil unless a nat session granted NAT datagrams
	listenDrops *uint64                // host counter at the start of tcp-capacity, when known
	unproven    uint64                 // tcp-capacity: connections refused awaiting HELLO; guarded by store.mu
}

// store holds sessions and enforces every count: sessions per invite and in
// total, live connections per session and in total, new connections per second,
// sessions with load at once and load bytes per invite per day.
type store struct {
	mu              sync.Mutex
	sessions        map[[16]byte]*session
	bySSID          map[uint16]*session
	byKeyID         map[uint8]*session // sessions granted UDP speed tests
	perInvite       map[string]int
	daily           map[string]*dayUse // load granted per invite today
	usage           string             // the file daily is kept in; "" keeps it in memory only
	liveConns       int
	maxConns        int
	maxSessions     int
	loadSessions    int
	maxLoadSessions int
	started         time.Time
	closing         bool // set by close: no new sessions or connections
	ports           bool // port probes are offered
	natICMP         bool // nat sessions learn the ICMP too-big their size probes draw
}

func newStore(maxConns, maxSessions, maxLoadSessions int, now time.Time) *store {
	return &store{
		sessions:        make(map[[16]byte]*session),
		bySSID:          make(map[uint16]*session),
		byKeyID:         make(map[uint8]*session),
		perInvite:       make(map[string]int),
		daily:           make(map[string]*dayUse),
		maxConns:        maxConns,
		maxSessions:     maxSessions,
		maxLoadSessions: maxLoadSessions,
		started:         now,
	}
}

func (s *store) load() protocol.Load {
	s.mu.Lock()
	defer s.mu.Unlock()
	return protocol.Load{
		Sessions:       len(s.sessions),
		Connections:    s.liveConns,
		MaxConnections: s.maxConns,
		UptimeS:        int64(time.Since(s.started).Seconds()),
	}
}

// create grants want within the invite's limits; ip is where the request came
// from, check what the session is for, transport what its load runs over:
// protocol.TransportQUIC, TransportUDP, or anything else for TCP. It returns the API
// error reason when the invite or the node has no room for another session. Load
// that cannot be granted now does not refuse the session.
func (s *store) create(invite string, lim InviteLimits, want protocol.Limits, ip netip.Addr, check, transport string, now time.Time) (*session, string) {
	g := protocol.Limits{
		Connections:  min(want.Connections, lim.MaxConnections),
		DialRate:     min(want.DialRate, lim.MaxDialRate),
		DurationS:    lim.MaxDurationS,
		IdleTimeoutS: min(want.IdleTimeoutS, lim.MaxIdleTimeoutS),
		PortRate:     min(want.PortRate, lim.MaxPortRate),
	}
	deriveKey := protocol.StampKey
	switch check {
	case protocol.CheckUDPCapacity:
		// The invite bounds echo traffic through its mapping count and dial rate.
		g.StampRate = min(want.StampRate, g.Connections/5+3*g.DialRate, protocol.MaxStampRate)
		deriveKey = protocol.EchoKey
	case protocol.CheckNAT:
		g.StampRate = min(want.StampRate, lim.MaxStampRate, natSessionRate)
		deriveKey = protocol.NATKey
	default:
		g.StampRate = min(want.StampRate, lim.MaxStampRate)
	}
	if want.DurationS > 0 {
		g.DurationS = min(want.DurationS, lim.MaxDurationS)
	}
	sess := &session{
		invite:  invite,
		ip:      ip,
		check:   check,
		granted: g,
		expires: now.Add(time.Duration(g.DurationS) * time.Second),
		dials:   newBucket(float64(g.DialRate), float64(g.DialRate), now),
		conns:   make(map[*dataConn]struct{}),
		secret:  make([]byte, 32),
	}
	rand.Read(sess.id[:])
	rand.Read(sess.secret)
	if check == protocol.CheckTCPCapacity {
		if drops, ok := netenv.ListenDrops(); ok {
			sess.listenDrops = &drops
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, protocol.ErrReasonBusy
	}
	if s.perInvite[invite] >= lim.MaxSessions {
		return nil, protocol.ErrReasonQuota
	}
	if len(s.sessions) >= s.maxSessions {
		return nil, protocol.ErrReasonBusy
	}
	if check == protocol.CheckStability {
		sess.idle = &idleState{key: protocol.HoldKey(sess.secret), udp: make(map[uint32]*holdMapping)}
	}
	if g.StampRate > 0 {
		sess.stamp = newStampState(s.freeSSID(), deriveKey(sess.secret), g.StampRate, now)
		s.bySSID[sess.stamp.ssid] = sess
		if check == protocol.CheckNAT {
			sess.nat = newNATState(g.StampRate, s.natICMP, now)
		}
	}
	if want.LoadBytes > 0 && lim.MaxLoadBytes > 0 && s.maxLoadSessions > 0 {
		s.grantLoad(sess, lim, want, ip, transport == protocol.TransportQUIC, now)
		if id, free := s.freeKeyID(); sess.load != nil && transport == protocol.TransportUDP && free {
			sess.speed = newSpeedState(id, sess.secret, sess.load)
			s.byKeyID[id] = sess
		}
	}
	if g.PortRate > 0 && s.ports {
		sess.ports = newPortsState(protocol.PortsKey(sess.secret), ip, g.PortRate, now)
	} else {
		sess.granted.PortRate = 0
	}
	s.sessions[sess.id] = sess
	s.perInvite[invite]++
	return sess, ""
}

// keepUsage takes up what the file at path says was granted today and keeps
// every later grant and return there.
func (s *store) keepUsage(path string, now time.Time) error {
	day := now.UTC().Truncate(24 * time.Hour)
	used, err := loadUsage(path, day)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for inv, n := range used {
		s.daily[inv] = &dayUse{day: day, used: n}
	}
	s.usage = path
	return nil
}

// saveUsage writes the latest day's grants to the usage file, if there is one. A
// failure is logged: the count in memory still holds until the node restarts.
// Callers hold s.mu.
func (s *store) saveUsage() {
	if s.usage == "" {
		return
	}
	var day time.Time
	for _, d := range s.daily {
		if d.day.After(day) {
			day = d.day
		}
	}
	used := make(map[string]int64)
	for inv, d := range s.daily {
		if d.day.Equal(day) && d.used > 0 {
			used[inv] = d.used
		}
	}
	if err := saveUsage(s.usage, day, used); err != nil {
		log.Printf("save load usage: %v", err)
	}
}

// grantLoad charges the grant to the invite's day at once, so sessions in
// parallel cannot overrun it; end returns what was not used. Callers hold s.mu.
func (s *store) grantLoad(sess *session, lim InviteLimits, want protocol.Limits, ip netip.Addr, quic bool, now time.Time) {
	day := now.UTC().Truncate(24 * time.Hour)
	d := s.daily[sess.invite]
	if d == nil || !d.day.Equal(day) {
		d = &dayUse{day: day}
		s.daily[sess.invite] = d
	}
	switch left := lim.MaxLoadBytesPerDay - d.used; {
	case s.loadSessions >= s.maxLoadSessions:
		sess.loadAns = &protocol.LoadGrant{Refused: protocol.ErrReasonBusy, RetryAfterS: loadRetryS}
	case left <= 0:
		retry := int(day.Add(24*time.Hour).Sub(now).Seconds()) + 1
		sess.loadAns = &protocol.LoadGrant{Refused: protocol.ErrReasonQuota, RetryAfterS: retry}
	default:
		bytes := min(want.LoadBytes, lim.MaxLoadBytes, left)
		conns := min(want.LoadConnections, lim.MaxLoadConnections)
		d.used += bytes
		s.loadSessions++
		sess.load = newLoadState(ip, quic, bytes, conns, day, now)
		sess.loadAns = &protocol.LoadGrant{Bytes: bytes, Connections: conns}
		s.saveUsage()
	}
}

// loadAllowance is how many more connections, beyond the per-address limits, may
// come from ip: the load connections of its live sessions.
func (s *store) loadAllowance(ip netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.sessions {
		if sess.load != nil && sess.load.ip == ip {
			n += sess.load.conns
		}
	}
	return n
}

// refusedUnproven books a connection from ip closed at the cap on connections
// awaiting HELLO against ip's TCP capacity sessions, which report it at their end.
func (s *store) refusedUnproven(ip netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if sess.ip == ip && sess.check == protocol.CheckTCPCapacity {
			sess.unproven++
		}
	}
}

// capacityAllowance gives a TCP capacity session's source three seconds of dials awaiting HELLO.
func (s *store) capacityAllowance(ip netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	n := 0
	for _, sess := range s.sessions {
		if sess.ip == ip && sess.check == protocol.CheckTCPCapacity && now.Before(sess.expires) {
			n += 3 * sess.granted.DialRate
		}
	}
	return n
}

// quicAllowance is how many HTTP/3 connections may come from ip: the load
// connections of its live sessions granted load over HTTP/3.
func (s *store) quicAllowance(ip netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.sessions {
		if sess.load != nil && sess.load.quic && sess.load.ip == ip {
			n += sess.load.conns
		}
	}
	return n
}

// loadSession returns the live session id with a load grant that the invite with
// token hash invite created, or nil.
func (s *store) loadSession(id [16]byte, invite string, now time.Time) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[id]
	if sess == nil || sess.load == nil || sess.invite != invite || !now.Before(sess.expires) {
		return nil
	}
	return sess
}

// admit counts c as live until release and counts no rejection. At the grant's limit the
// caller replaces the least recently heard connection so a silent drop cannot hold a slot.
// An unfinished IDLE must stay quiet. Replacing it would report a break on a live path.
func (s *store) admit(h protocol.Hello, c *dataConn, now time.Time) (protocol.Reason, *dataConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[h.SessionID]
	if s.closing {
		return protocol.ReasonShuttingDown, nil
	}
	if sess == nil || !now.Before(sess.expires) || !h.Verify(sess.secret) {
		return protocol.ReasonAuth, nil
	}
	full := len(sess.conns) >= sess.granted.Connections
	switch {
	case !full && s.liveConns >= s.maxConns:
		return protocol.ReasonBusy, nil
	case !sess.dials.allow(now):
		return protocol.ReasonQuota, nil
	}
	var replaced *dataConn
	if full {
		for old := range sess.conns {
			if old.idle != nil && old.idle.Outcome == protocol.IdlePending {
				continue
			}
			if replaced == nil || old.heard.Load() < replaced.heard.Load() {
				replaced = old
			}
		}
		if replaced == nil {
			return protocol.ReasonQuota, nil
		}
		delete(sess.conns, replaced)
		s.liveConns--
	}
	c.heard.Store(now.UnixNano())
	sess.conns[c] = struct{}{}
	s.liveConns++
	return 0, replaced
}

func (s *store) release(id [16]byte, c *dataConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.sessions[id]; sess != nil {
		if _, ok := sess.conns[c]; ok {
			delete(sess.conns, c)
			s.liveConns--
		}
	}
}

func (s *store) liveSession(id [16]byte) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.sessions[id]; !s.closing && sess != nil && time.Now().Before(sess.expires) {
		return sess
	}
	return nil
}

// end removes sessions matching pick and returns their live connections, so the
// caller can tell them why they are closing without holding the lock on writes.
func (s *store) end(pick func(*session) bool) []*dataConn {
	s.mu.Lock()
	var conns []*dataConn
	var idle []*idleState
	returned := false
	for id, sess := range s.sessions {
		if !pick(sess) {
			continue
		}
		for c := range sess.conns {
			conns = append(conns, c)
		}
		s.liveConns -= len(sess.conns)
		if sess.idle != nil {
			idle = append(idle, sess.idle)
		}
		if sess.stamp != nil {
			delete(s.bySSID, sess.stamp.ssid)
		}
		if sess.speed != nil {
			delete(s.byKeyID, sess.speed.keyID)
		}
		if sess.load != nil {
			sess.load.finish()
			s.loadSessions--
			if d := s.daily[sess.invite]; d != nil && d.day.Equal(sess.load.day) {
				d.used -= sess.load.unused()
				returned = true
			}
		}
		s.perInvite[sess.invite]--
		if s.perInvite[sess.invite] == 0 {
			delete(s.perInvite, sess.invite)
		}
		delete(s.sessions, id)
	}
	if returned {
		s.saveUsage()
	}
	s.mu.Unlock()
	for _, st := range idle {
		st.stopHolds()
	}
	return conns
}

// close ends every session and refuses new ones and new connections from then on,
// so a HELLO racing the shutdown hears shutting_down instead of auth.
func (s *store) close() []*dataConn {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	return s.end(func(*session) bool { return true })
}

// closeAll sends CLOSE(reason) to each connection and closes it.
func closeAll(conns []*dataConn, reason protocol.Reason) {
	for _, c := range conns {
		c.send(protocol.Frame{Type: protocol.TypeClose, Reason: reason})
		c.conn.Close()
	}
}
