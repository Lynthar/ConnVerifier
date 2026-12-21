package node

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netenv"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// routes serves the control plane behind the per-address request limit, and the
// load endpoints without it: a load check sends tens of requests a second.
func (s *server) routes() http.Handler {
	control := http.NewServeMux()
	control.HandleFunc("POST "+protocol.PathSessions, s.createSession)
	control.HandleFunc("DELETE "+protocol.PathSessions+"/{id}", s.endSession)
	control.HandleFunc("GET "+protocol.PathSessions+"/{id}"+protocol.PortsSeen, s.portsSeen)
	control.HandleFunc("GET "+protocol.PathSessions+"/{id}"+protocol.IdlePath, s.idleResults)
	control.HandleFunc("POST "+protocol.PathSessions+"/{id}"+protocol.CallbackPath, s.callback)
	limited := s.requests.wrap(control)
	load := s.loadRoutes()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := load.Handler(r); pattern != "" {
			load.ServeHTTP(w, r)
			return
		}
		limited.ServeHTTP(w, r)
	})
}

// authenticate finds the invite whose token the request bears.
func (s *server) authenticate(r *http.Request) (InviteRecord, bool) {
	b64, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return InviteRecord{}, false
	}
	token, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil || len(token) != 32 {
		return InviteRecord{}, false
	}
	invites, err := s.invites.get(s.cfg.stateDir)
	if err != nil {
		log.Printf("read invites: %v", err)
		return InviteRecord{}, false
	}
	h := tokenHash(token)
	for _, inv := range invites {
		if subtle.ConstantTimeCompare([]byte(inv.TokenSHA256), []byte(h)) == 1 {
			return inv, true
		}
	}
	return InviteRecord{}, false
}

func (s *server) createSession(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, protocol.ErrReasonAuth, 0, "unknown or revoked invite")
		return
	}
	var req protocol.SessionRequest
	if err := protocol.DecodeJSON(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, err.Error())
		return
	}
	switch req.Check {
	case protocol.CheckBaseline, protocol.CheckLoad, protocol.CheckStability, protocol.CheckUDPCapacity, protocol.CheckNAT:
		if !s.udp {
			req.Want.StampRate = 0
		}
	case protocol.CheckTCPCapacity, protocol.CheckPorts:
		req.Want.StampRate = 0
	default:
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, "unsupported check")
		return
	}
	if req.Check != protocol.CheckLoad {
		req.Want.LoadBytes, req.Want.LoadConnections = 0, 0
	}
	if req.Check != protocol.CheckPorts {
		req.Want.PortRate = 0
	}
	transport := protocol.TransportTCP // what the node does not offer is granted as TCP
	switch {
	case req.Check != protocol.CheckLoad:
	case req.Transport == protocol.TransportQUIC && s.quicPort > 0, req.Transport == protocol.TransportUDP && s.speedPort > 0:
		transport = req.Transport
	}
	now := time.Now()
	sess, reason := s.store.create(inv.TokenSHA256, inv.Limits, req.Want, requestIP(r), req.Check, transport, now)
	switch reason {
	case protocol.ErrReasonQuota:
		writeError(w, http.StatusTooManyRequests, reason, 60, "this invite already has its maximum number of sessions")
		return
	case protocol.ErrReasonBusy:
		writeError(w, http.StatusServiceUnavailable, reason, 60, "the node has no room for another session")
		return
	}
	observed := observedAddr(r)
	if s.cfg.logConnections {
		log.Printf("session for %q from %s granted %+v", inv.Label, observed, sess.granted)
	}
	resp := protocol.SessionResponse{
		SessionID:    protocol.EncodeID(sess.id[:]),
		Secret:       protocol.EncodeID(sess.secret),
		ExpiresAt:    sess.expires.UTC(),
		ObservedAddr: observed,
		Granted:      sess.granted,
		Node:         s.nodeInfo(),
	}
	if sess.stamp != nil {
		resp.Stamp = &protocol.StampGrant{SSID: sess.stamp.ssid}
	}
	resp.Load = sess.loadAns
	if a := sess.loadAns; a != nil && a.Refused == "" {
		g := *a
		if sess.load.quic {
			g.QUIC = &protocol.QUICGrant{Port: s.quicPort}
		}
		if sess.speed != nil {
			g.UDP = &protocol.UDPGrant{Port: s.speedPort, KeyID: int(sess.speed.keyID), Time: now.Unix()}
		}
		if cc := netenv.TCPCongestion(); len(cc) <= 64 { // read now: a connection gets the default at its start
			g.TCPCongestion = cc
		}
		resp.Load = &g
	}
	if sess.ports != nil {
		resp.Ports = &protocol.PortsGrant{Port: s.portsPort, ExcludeTCP: s.portsExTCP, ExcludeUDP: s.portsExUDP}
	}
	if sess.nat != nil {
		g := &protocol.NATGrant{Downs: protocol.MaxNATDowns, Filters: protocol.MaxNATFilters}
		if s.nat.port != nil {
			g.Port = s.speedPort
		}
		if a := s.nat.alt(sess.ip); a.pc != nil {
			g.Alt = a.addr.String()
		}
		if sock := socketOf(r); s.savesSYN && sock != nil {
			g.MSS, _ = netx.SYNMSS(sock)
		}
		resp.NAT = g
	}
	writeJSON(w, http.StatusCreated, resp)
}

func observedAddr(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	return ""
}

func (s *server) sessionID(w http.ResponseWriter, r *http.Request) ([16]byte, string, bool) {
	inv, ok := s.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, protocol.ErrReasonAuth, 0, "unknown or revoked invite")
		return [16]byte{}, "", false
	}
	id, err := protocol.DecodeID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, "bad session id")
		return id, "", false
	}
	return id, inv.TokenSHA256, true
}

func (s *server) idleResults(w http.ResponseWriter, r *http.Request) {
	id, invite, ok := s.sessionID(w, r)
	if !ok {
		return
	}
	sess := s.store.liveSession(id)
	if sess == nil || sess.invite != invite {
		writeError(w, http.StatusNotFound, protocol.ErrReasonBadRequest, 0, "no such session")
		return
	}
	if sess.idle == nil {
		writeError(w, http.StatusBadRequest, protocol.ErrReasonBadRequest, 0, "not a stability session")
		return
	}
	writeJSON(w, http.StatusOK, s.store.idleResponse(sess.idle, observedAddr(r)))
}

func (s *server) endSession(w http.ResponseWriter, r *http.Request) {
	id, invite, ok := s.sessionID(w, r)
	if !ok {
		return
	}
	var ended *session
	conns := s.store.end(func(sess *session) bool {
		match := sess.id == id && sess.invite == invite
		if match {
			ended = sess
		}
		return match
	})
	if ended == nil {
		writeError(w, http.StatusNotFound, protocol.ErrReasonBadRequest, 0, "no such session")
		return
	}
	var resp protocol.SessionEnd
	if ended.listenDrops != nil {
		if drops, ok := netenv.ListenDrops(); ok && drops >= *ended.listenDrops {
			delta := drops - *ended.listenDrops
			resp.ListenDrops = &delta
		}
	}
	if ended.check == protocol.CheckTCPCapacity {
		refused := ended.unproven // no longer in the store: nothing adds to it now
		resp.RefusedUnproven = &refused
	}
	closeAll(conns, protocol.ReasonSessionEnded)
	resp.Node = s.nodeInfo()
	if ended.stamp != nil {
		resp.Stamp = ended.stamp.counts()
	}
	if ended.load != nil {
		counts := ended.load.finish() // end already finished it; this reads the counts
		if ended.speed != nil {
			counts.UDP = ended.speed.results()
		}
		resp.Load = &counts
	}
	if ended.ports != nil {
		resp.Ports = ended.ports.counts()
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, reason string, retryAfterS int, msg string) {
	if len(msg) > 200 {
		msg = msg[:200]
	}
	writeJSON(w, status, protocol.ErrorResponse{Reason: reason, RetryAfterS: retryAfterS, Message: msg})
}

// requestLimiter caps control-plane requests per source address. Entries idle
// for a minute are dropped so the map cannot grow without bound.
type requestLimiter struct {
	mu      sync.Mutex
	rate    float64
	buckets map[netip.Addr]*bucket
}

func newRequestLimiter(rate float64) *requestLimiter {
	return &requestLimiter{rate: rate, buckets: make(map[netip.Addr]*bucket)}
}

func (l *requestLimiter) allow(a netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 4096 {
		for k, b := range l.buckets {
			if now.Sub(b.last) > time.Minute {
				delete(l.buckets, k)
			}
		}
	}
	b := l.buckets[a]
	if b == nil {
		nb := newBucket(l.rate, l.rate, now)
		b = &nb
		l.buckets[a] = b
	}
	return b.allow(now)
}

func (l *requestLimiter) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(requestIP(r), time.Now()) {
			writeError(w, http.StatusTooManyRequests, protocol.ErrReasonQuota, 1, "too many requests")
			return
		}
		h.ServeHTTP(w, r)
	})
}
