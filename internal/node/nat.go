package node

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	filterRounds   = 3
	filterSpacing  = 300 * time.Millisecond
	callbackDial   = 3 * time.Second
	callbackTries  = 2
	callbackGap    = 300 * time.Millisecond
	natSessionRate = 50 // NAT datagrams per second a nat session asks for at most
)

// natState is what a nat session may still do. Its datagrams arrive on up to
// three sockets, each read by its own goroutine, so everything here is locked.
type natState struct {
	mu       sync.Mutex
	rate     bucket
	downs    int
	filters  int
	called   bool
	mtu      uint16 // least next-hop MTU of ICMP too-big toward the session, 0 for none
	seesICMP bool
}

func newNATState(rate int, seesICMP bool, now time.Time) *natState {
	return &natState{rate: newBucket(float64(rate), float64(rate), now), downs: protocol.MaxNATDowns,
		filters: protocol.MaxNATFilters, seesICMP: seesICMP}
}

func (n *natState) allow(now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rate.allow(now)
}

// take spends one of *left, reporting whether there was one.
func (n *natState) take(left *int) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if *left <= 0 {
		return false
	}
	*left--
	return true
}

func (n *natState) takeCallback() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	used := n.called
	n.called = true
	return !used
}

func (n *natState) noteMTU(mtu int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if mtu > 0 && mtu < protocol.NATMTUUnknown && (n.mtu == protocol.NATMTUNone || uint16(mtu) < n.mtu) {
		n.mtu = uint16(mtu)
	}
}

func (n *natState) seen() uint16 {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.seesICMP {
		return protocol.NATMTUUnknown
	}
	return n.mtu
}

// natSockets are where a nat session's datagrams arrive and leave: the STAMP
// socket, the speed-test socket and an alternate address per family.
type natSockets struct {
	main, port net.PacketConn
	alt4, alt6 altSocket
	seesICMP   bool // the main socket keeps ICMP too-big for netx.TooBigs
	seesFrags  bool // the main socket reports fragment sizes to netx.ReadFrag
}

type altSocket struct {
	pc   net.PacketConn
	addr netip.AddrPort
}

// alt is the alternate address of ip's family.
func (k *natSockets) alt(ip netip.Addr) altSocket {
	if ip.Is4() {
		return k.alt4
	}
	return k.alt6
}

func (k *natSockets) via(v byte, ip netip.Addr) net.PacketConn {
	switch v {
	case protocol.NATViaMain:
		return k.main
	case protocol.NATViaPort:
		return k.port
	}
	return k.alt(ip).pc
}

// natSockets records where nat datagrams arrive. The STAMP socket sends with DF
// at full size, so NATSizeDown measures the path, keeps ICMP where it can, and
// tells a NATSizeProbe that arrived in fragments where it can.
func (s *server) natSockets(sk Sockets) error {
	s.nat.main, s.nat.port = sk.STAMP, sk.Speed
	for _, pc := range sk.Alt {
		a := altSocket{pc: pc, addr: udpAddrPort(pc.LocalAddr())}
		switch {
		case !a.addr.IsValid() || a.addr.Addr().IsUnspecified():
			return errors.New("listen-alt: an alternate socket must be bound to one address")
		case a.addr.Addr().Is4() && s.nat.alt4.pc == nil:
			s.nat.alt4 = a
		case a.addr.Addr().Is6() && s.nat.alt6.pc == nil:
			s.nat.alt6 = a
		default:
			return errors.New("listen-alt: at most one alternate address per family")
		}
	}
	if sc, ok := sk.STAMP.(syscall.Conn); ok {
		keeps, err := netx.ProbeMTU(sc)
		if err != nil {
			log.Printf("nat: STAMP socket cannot send at full size: %v", err)
		}
		s.nat.seesICMP = keeps
		s.nat.seesFrags = netx.KeepFragSizes(sc)
	}
	s.store.natICMP = s.nat.seesICMP
	s.savesSYN = netx.SaveSYN(sk.TCP)
	return nil
}

// serveAlt answers nat datagrams on an alternate address until pc closes.
func (s *server) serveAlt(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, protocol.NATMaxSize+1)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.natDatagram(ctx, protocol.NATViaAddr, pc, from, buf[:n], -1)
	}
}

// fragMTU is NATSizeAck.MTU for a probe netx.ReadFrag said frag of.
func (k *natSockets) fragMTU(frag int) uint16 {
	if !k.seesFrags || frag < 0 {
		return protocol.NATMTUUnknown
	}
	return uint16(min(frag, protocol.NATMTUUnknown-1))
}

// natDatagram hands b to its nat session, reporting whether it was a nat datagram.
// frag is what netx.ReadFrag said of b.
func (s *server) natDatagram(ctx context.Context, via byte, pc net.PacketConn, from net.Addr, b []byte, frag int) bool {
	ssid, ok := protocol.NATSSID(b)
	if !ok {
		return false
	}
	now := time.Now()
	if sess := s.store.stampSession(ssid, now); sess != nil && sess.nat != nil {
		s.handleNAT(ctx, sess, via, pc, from, b, frag, now)
	}
	return true
}

// handleNAT answers one datagram of a nat session that arrived on socket via.
// Every reply goes to the datagram's source, which must be on the session's IP;
// only NATSizeDown is larger than its request, and a session gets few of those.
func (s *server) handleNAT(ctx context.Context, sess *session, via byte, pc net.PacketConn, from net.Addr, b []byte, frag int, now time.Time) {
	st, n := sess.stamp, sess.nat
	p, err := protocol.ParseNAT(b, st.key)
	if err != nil {
		return
	}
	addr := udpAddrPort(from)
	if addr.Addr() != sess.ip {
		st.otherAddr.Add(1)
		return
	}
	if !n.allow(now) {
		st.overRate.Add(1)
		return
	}
	reply := protocol.NAT{SSID: p.SSID, Seq: p.Seq}
	switch {
	case p.Kind == protocol.NATMapRequest:
		reply.Kind, reply.Via, reply.Addr = protocol.NATMapReply, via, addr
	case p.Kind == protocol.NATSizeProbe && via == protocol.NATViaMain:
		reply.Kind, reply.Size, reply.MTU = protocol.NATSizeAck, uint16(len(b)), s.nat.fragMTU(frag)
	case p.Kind == protocol.NATSizeRequest && via == protocol.NATViaMain && n.take(&n.downs):
		reply.Kind, reply.Size, reply.MTU = protocol.NATSizeDown, p.Size, n.seen()
	case p.Kind == protocol.NATFilterRequest && via == protocol.NATViaMain && n.take(&n.filters):
		st.received.Add(1)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.filterProbes(ctx, sess, p, from)
		}()
		return
	default:
		return
	}
	if _, err := pc.WriteTo(reply.Marshal(st.key), from); err == nil {
		st.received.Add(1)
	}
}

// filterProbes sends NATFilterProbe from each of the node's sockets to a
// mapping that so far has only sent to the STAMP port.
func (s *server) filterProbes(ctx context.Context, sess *session, req protocol.NAT, to net.Addr) {
	t := time.NewTicker(filterSpacing)
	defer t.Stop()
	for round := range filterRounds {
		if round > 0 {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		for _, via := range []byte{protocol.NATViaMain, protocol.NATViaPort, protocol.NATViaAddr} {
			if pc := s.nat.via(via, sess.ip); pc != nil {
				probe := protocol.NAT{Kind: protocol.NATFilterProbe, Via: via, SSID: req.SSID, Seq: req.Seq}
				pc.WriteTo(probe.Marshal(sess.stamp.key), to)
			}
		}
	}
}

// noteTooBigs hands ICMP too-big messages the STAMP socket drew to the nat
// sessions on their destination's IP.
func (s *server) noteTooBigs(pc net.PacketConn) {
	sc, ok := pc.(syscall.Conn)
	if !s.nat.seesICMP || !ok {
		return
	}
	for _, tb := range netx.TooBigs(sc) {
		s.store.noteTooBig(tb.To.Addr(), tb.MTU)
	}
}

func (s *store) noteTooBig(ip netip.Addr, mtu int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if sess.nat != nil && sess.ip == ip {
			sess.nat.noteMTU(mtu)
		}
	}
}

// callback connects back to the IP the session was opened from, on the port the
// client listens on, and sends it the session's token over TCP and UDP. A session
// gets one.
func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	id, invite, ok := s.sessionID(w, r)
	if !ok {
		return
	}
	sess := s.store.liveSession(id)
	if sess == nil || sess.invite != invite {
		writeError(w, http.StatusNotFound, protocol.ErrReasonBadRequest, 0, "no such session")
		return
	}
	var req protocol.CallbackRequest
	switch err := protocol.DecodeJSON(r.Body, &req); {
	case sess.nat == nil:
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, "not a nat session")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, err.Error())
		return
	case requestIP(r) != sess.ip:
		writeError(w, http.StatusForbidden, protocol.ErrReasonAuth, 0, "a callback goes only to the address that opened the session")
		return
	case !sess.nat.takeCallback():
		writeError(w, http.StatusTooManyRequests, protocol.ErrReasonQuota, 0, "this session has had its callback")
		return
	}
	to := netip.AddrPortFrom(sess.ip, uint16(req.Port))
	token := protocol.NATToken(sess.secret)
	sent := make(chan int, 1)
	go func() { sent <- s.callbackUDP(r.Context(), to, token) }()
	tcp := callbackTCP(r.Context(), localIP(r), to, token)
	writeJSON(w, http.StatusOK, protocol.CallbackResponse{TCP: tcp, UDP: <-sent})
}

// localIP is the node's address the request arrived at, invalid when unknown.
func localIP(r *http.Request) netip.Addr {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return ap.Addr().Unmap()
		}
	}
	return netip.Addr{}
}

// callbackTCP connects from the node's address the client reached, so a host with
// more than one address does not call back from one the client cannot know.
func callbackTCP(ctx context.Context, from netip.Addr, to netip.AddrPort, token [32]byte) string {
	var local netip.AddrPort
	if from.IsValid() && from.Is4() == to.Addr().Is4() {
		local = netip.AddrPortFrom(from, 0)
	}
	var err error
	for range callbackTries {
		var c net.Conn
		if c, err = netx.DialTCPFrom(ctx, local, to.String(), callbackDial); err == nil {
			c.SetWriteDeadline(time.Now().Add(callbackDial))
			werr := netx.WriteFull(c, token[:])
			c.Close()
			if werr != nil {
				return protocol.CallbackFailed
			}
			return protocol.CallbackConnected
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() || ctx.Err() != nil {
			break
		}
	}
	var ne net.Error
	switch {
	case netx.IsRefused(err), netx.IsReset(err):
		return protocol.CallbackRefused
	case netx.IsUnreachable(err):
		return protocol.CallbackUnreachable
	case errors.As(err, &ne) && ne.Timeout():
		return protocol.CallbackTimeout
	}
	return protocol.CallbackFailed
}

// callbackUDP sends the token from the STAMP socket.
func (s *server) callbackUDP(ctx context.Context, to netip.AddrPort, token [32]byte) int {
	if s.nat.main == nil {
		return 0
	}
	sent := 0
	for i := range protocol.NATCallbackDatagrams {
		if i > 0 {
			select {
			case <-ctx.Done():
				return sent
			case <-time.After(callbackGap):
			}
		}
		if _, err := s.nat.main.WriteTo(token[:], net.UDPAddrFromAddrPort(to)); err == nil {
			sent++
		}
	}
	return sent
}
