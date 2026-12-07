package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/i18n"
	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

const (
	portsProbeTimeout = 5 * time.Second // accept to a whole probe, and reply to the client's close
	portsAllowanceS   = 3               // seconds of a session's granted rate it may hold unproven
	maxPortsAddrs     = 8               // addresses a session's probes may come from
)

// portsState is one session's port probes. The rate bucket covers both protocols.
type portsState struct {
	key  []byte
	addr netip.Addr // where the session was opened from
	rate int

	mu      sync.Mutex // guards the fields below
	bucket  bucket
	udpFrom netip.Addr // latched on the first authenticated UDP probe
	seen    [protocol.PortsSeenLen]byte
	addrs   []netip.Addr // where authenticated probes came from

	tcpReplies, udpReplies, overRate, otherAddr atomic.Uint64
}

func newPortsState(key []byte, addr netip.Addr, rate int, now time.Time) *portsState {
	return &portsState{key: key, addr: addr, rate: rate, bucket: newBucket(float64(rate), float64(rate), now), addrs: []netip.Addr{addr}}
}

// admit records an authenticated probe from ip and reports whether it fits the rate.
func (st *portsState) admit(ip netip.Addr, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !slices.Contains(st.addrs, ip) && len(st.addrs) < maxPortsAddrs {
		st.addrs = append(st.addrs, ip)
	}
	if !st.bucket.allow(now) {
		st.overRate.Add(1)
		return false
	}
	return true
}

func (st *portsState) counts() *protocol.PortCounts {
	return &protocol.PortCounts{
		TCPReplies: st.tcpReplies.Load(), UDPReplies: st.udpReplies.Load(),
		OverRate: st.overRate.Load(), OtherAddr: st.otherAddr.Load(),
	}
}

// portsSession returns the port-probe state of the live session id, or nil.
func (s *store) portsSession(id [16]byte, now time.Time) *portsState {
	return s.portsOf(id, "", now)
}

// portsOf is portsSession limited, unless invite is empty, to the sessions the
// invite with that token hash created.
func (s *store) portsOf(id [16]byte, invite string, now time.Time) *portsState {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[id]
	if s.closing || sess == nil || sess.ports == nil || !now.Before(sess.expires) || (invite != "" && sess.invite != invite) {
		return nil
	}
	return sess.ports
}

// portsAllowance is how many more unproven port-probe connections, beyond the
// per-address limit, may come from ip: what the live sessions it probed for may
// have in flight.
func (s *store) portsAllowance(ip netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.sessions {
		if st := sess.ports; st != nil {
			st.mu.Lock()
			if slices.Contains(st.addrs, ip) {
				n += st.rate * portsAllowanceS
			}
			st.mu.Unlock()
		}
	}
	return n
}

// servePortsTCP answers TCP port probes on ln until it is closed.
func (s *server) servePortsTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ip := remoteIP(conn)
		if !s.portsPending.acquire(ip, s.store.portsAllowance(ip)) {
			s.stats.refusedPorts.Add(1)
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.portProbeTCP(conn, ip)
		}()
	}
}

// portProbeTCP answers one probe and waits for the client to close: the client
// resets the connection, so neither end nor a NAT on the way keeps it long.
func (s *server) portProbeTCP(conn net.Conn, ip netip.Addr) {
	defer conn.Close()
	release := sync.OnceFunc(func() { s.portsPending.release(ip) })
	defer release()
	conn.SetDeadline(time.Now().Add(portsProbeTimeout))
	var b [protocol.PortProbeLen]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return
	}
	now := time.Now()
	id, ok := protocol.PortProbeSession(b[:])
	if !ok {
		return
	}
	st := s.store.portsSession(id, now)
	if st == nil {
		return
	}
	p, err := protocol.ParsePortProbe(b[:], st.key)
	if err != nil {
		return
	}
	release()
	reply := protocol.PortReply{Type: protocol.PortTypeOverRate, Port: p.Port, Nonce: p.Nonce}
	if st.admit(ip, now) {
		orig, err := netx.OriginalPort(conn)
		if err != nil { // no conntrack entry: nothing redirected this connection
			orig = addrPort(conn.LocalAddr())
		}
		reply = protocol.PortReply{Type: protocol.PortTypeReply, Port: uint16(orig), SameAddr: ip == st.addr, Nonce: p.Nonce}
		st.tcpReplies.Add(1)
	}
	out := reply.Marshal(st.key)
	if netx.WriteFull(conn, out[:]) != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(portsProbeTimeout))
	io.Copy(io.Discard, conn)
}

// servePortsUDP answers UDP port probes on pc until it is closed. A probe is
// answered only when it names a live session, verifies, comes from the address
// of the session's first UDP probe and fits the rate; the reply has its length.
func (s *server) servePortsUDP(ctx context.Context, pc net.PacketConn) {
	dc, withDst := pc.(netx.DstConn)
	buf := make([]byte, protocol.PortProbeLen+1) // one spare byte exposes oversized packets
	for {
		var n int
		var from netip.AddrPort
		var dst netip.Addr
		var err error
		if withDst {
			n, from, dst, err = dc.ReadFromDst(buf)
		} else {
			var a net.Addr
			n, a, err = pc.ReadFrom(buf)
			if err == nil {
				from = udpAddrPort(a)
			}
		}
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		now := time.Now()
		id, ok := protocol.PortProbeSession(buf[:n])
		if !ok {
			continue
		}
		st := s.store.portsSession(id, now)
		if st == nil {
			continue
		}
		p, err := protocol.ParsePortProbe(buf[:n], st.key)
		if err != nil {
			continue
		}
		ip := from.Addr()
		if !st.seenUDP(ip, p.Port) {
			continue
		}
		if !st.admit(ip, now) {
			continue
		}
		out := protocol.PortReply{Type: protocol.PortTypeReply, Port: p.Port, SameAddr: ip == st.addr, Nonce: p.Nonce}.Marshal(st.key)
		if withDst {
			err = dc.WriteToFrom(out[:], from, dst)
		} else {
			_, err = pc.WriteTo(out[:], net.UDPAddrFromAddrPort(from))
		}
		if err == nil {
			st.udpReplies.Add(1)
		}
	}
}

// seenUDP records an authenticated UDP probe for port and reports whether it came
// from the address the session's UDP probes are answered at.
func (st *portsState) seenUDP(ip netip.Addr, port uint16) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.udpFrom.IsValid() {
		st.udpFrom = ip
	}
	if ip != st.udpFrom {
		protocol.SetPortSeen(st.seen[protocol.PortsSeenLen/2:], port)
		st.otherAddr.Add(1)
		return false
	}
	protocol.SetPortSeen(st.seen[:protocol.PortsSeenLen/2], port)
	return true
}

// portsSeen answers with the session's record of UDP probes, for the client to
// tell a probe lost on the way to the node from its reply lost on the way back.
func (s *server) portsSeen(w http.ResponseWriter, r *http.Request) {
	inv, ok := s.authenticate(r)
	id, err := protocol.DecodeID(r.PathValue("id"))
	if !ok || err != nil {
		writeError(w, http.StatusNotFound, protocol.ErrReasonBadRequest, 0, "no such session with a ports grant")
		return
	}
	st := s.store.portsOf(id, inv.TokenSHA256, time.Now())
	if st == nil {
		writeError(w, http.StatusNotFound, protocol.ErrReasonBadRequest, 0, "no such session with a ports grant")
		return
	}
	st.mu.Lock()
	seen := st.seen
	st.mu.Unlock()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(seen)))
	w.Write(seen[:])
}

// parsePortList reads "22,8000-8100" into sorted ranges.
func parsePortList(s string) ([][2]int, error) {
	var out [][2]int
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(item, "-")
		a, err1 := strconv.Atoi(lo)
		b, err2 := a, error(nil)
		if isRange {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || a < 1 || b < a || b > 65535 {
			return nil, i18n.Errorf("config.node.exclude_range", map[string]any{"value": strconv.Quote(item)})
		}
		out = append(out, [2]int{a, b})
	}
	return mergeRanges(out), nil
}

// mergeRanges sorts ranges and joins those that overlap or touch.
func mergeRanges(rs [][2]int) [][2]int {
	slices.SortFunc(rs, func(a, b [2]int) int { return a[0] - b[0] })
	var out [][2]int
	for _, r := range rs {
		if n := len(out); n > 0 && r[0] <= out[n-1][1]+1 {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
}

// portsExclusions are the ports, per protocol, that do not reach the ports
// socket: the node's other sockets and what the operator excluded.
func portsExclusions(port int, tcp, udp []int, operator [][2]int) (exTCP, exUDP [][2]int) {
	with := func(ports []int) [][2]int {
		rs := append(slices.Clone(operator), [2]int{port, port})
		for _, p := range ports {
			if p > 0 {
				rs = append(rs, [2]int{p, p})
			}
		}
		return mergeRanges(rs)
	}
	return with(tcp), with(udp)
}

// nftSet renders ranges as an nftables anonymous set.
func nftSet(rs [][2]int) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = strconv.Itoa(r[0])
		if r[1] > r[0] {
			parts[i] += "-" + strconv.Itoa(r[1])
		}
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// portsRules is the nftables ruleset that sends every other TCP and UDP port of
// this host's own addresses to the ports socket. Only new flows addressed to
// this host match, so routed traffic and the host's own connections pass.
func portsRules(port int, exTCP, exUDP [][2]int) string {
	return fmt.Sprintf(`# Port checks: every TCP and UDP port of this host's addresses, except those
# listed, goes to port %[1]d. Load: nft -f FILE. Remove: nft delete table inet connverifier_ports
table inet connverifier_ports {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local tcp dport != %[2]s redirect to :%[1]d
		fib daddr type local udp dport != %[3]s redirect to :%[1]d
	}
}
`, port, nftSet(exTCP), nftSet(exUDP))
}
