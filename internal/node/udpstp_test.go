package node

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// speedServer runs s with UDP speed tests on an in-memory port, and creates a
// session with a UDP load grant from ip.
func speedServer(t *testing.T, s *server, ip netip.Addr) (*memnet.PacketConn, *session) {
	t.Helper()
	s.speedPort = 7445
	pc := memnet.NewPacketConn("192.0.2.10:7445")
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { s.serve(ctx, Sockets{TCP: memnet.NewListener(), Speed: pc}); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	sess, reason := s.store.create("inv", DefaultInviteLimits, loadWant(1<<30, 1), ip, "", protocol.TransportUDP, time.Now())
	if reason != "" || sess.speed == nil {
		t.Fatalf("no UDP speed test grant: %q %+v", reason, sess)
	}
	return pc, sess
}

// answers sends b from a fresh client socket and returns what comes back within
// a moment.
func answers(c *memnet.Conn, b []byte) [][]byte {
	c.Write(b)
	var out [][]byte
	buf := make([]byte, 2048)
	for {
		c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, err := c.Read(buf)
		if err != nil {
			return out
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
}

func setupRequest(sess *session, at time.Time, change func(*protocol.UDPSTPSetup)) ([]byte, protocol.UDPSTPKeys) {
	p := protocol.UDPSTPSetup{
		Version: protocol.UDPSTPVersion, McCount: 1, McIdent: 7,
		Auth: protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus, UnixTime: uint32(at.Unix()), KeyID: sess.speed.keyID},
	}
	if change != nil {
		change(&p)
	}
	keys := protocol.DeriveUDPSTPKeys(sess.speed.shared, p.Auth.UnixTime)
	b := p.Marshal(keys.Client)
	return b[:], keys
}

// A Setup Request is answered only when it names a live session's key, verifies
// under it and comes from the address the session was opened from.
func TestSpeedSetupNeedsTheSessionsKeyAndAddress(t *testing.T) {
	s, _ := testServer(t, 10)
	pc, sess := speedServer(t, s, memClient)
	now := time.Now()

	good, _ := setupRequest(sess, now, nil)
	unknown, _ := setupRequest(sess, now, func(p *protocol.UDPSTPSetup) { p.Auth.KeyID++ })
	forged := append([]byte(nil), good...)
	forged[6] ^= 1
	for name, b := range map[string][]byte{"another key ID": unknown, "a changed byte": forged, "a short PDU": good[:40], "not a PDU": []byte("hello")} {
		if got := answers(pc.Dial(), b); len(got) != 0 {
			t.Errorf("%s was answered with %d datagrams", name, len(got))
		}
	}

	got := answers(pc.Dial(), good)
	if len(got) != 2 || len(got[0]) != protocol.UDPSTPSetupLen || len(got[1]) != protocol.UDPSTPNullLen {
		t.Fatalf("a good request got %d datagrams", len(got))
	}
	_, keys := setupRequest(sess, now, nil)
	reply, err := protocol.ParseUDPSTPSetup(got[0], keys.Server)
	if err != nil || !reply.Response || reply.Result != protocol.UDPSTPSetupOK || reply.TestPort != 7445 {
		t.Fatalf("setup response %+v %v", reply, err)
	}
	if _, err := protocol.ParseUDPSTPNull(got[1], keys.Server); err != nil {
		t.Fatalf("null request: %v", err)
	}
	// One test at a time: the session's second request waits for the first to end.
	if got := answers(pc.Dial(), good); len(got) != 0 {
		t.Errorf("a second request during a test got %d datagrams", len(got))
	}
}

func TestSpeedSetupFromAnotherAddress(t *testing.T) {
	s, _ := testServer(t, 10)
	pc, sess := speedServer(t, s, netip.MustParseAddr("198.51.100.7")) // not where memnet's clients are
	good, _ := setupRequest(sess, time.Now(), nil)
	if got := answers(pc.Dial(), good); len(got) != 0 {
		t.Fatalf("a request from another address got %d datagrams", len(got))
	}
}

// A request that verifies but cannot be served is told why, in a response no
// longer than the request, and opens no test.
func TestSpeedSetupRefusals(t *testing.T) {
	s, _ := testServer(t, 10)
	pc, sess := speedServer(t, s, memClient)
	now := time.Now()
	for _, tc := range []struct {
		name   string
		at     time.Time
		change func(*protocol.UDPSTPSetup)
		want   uint8
	}{
		{"a time ten seconds old", now.Add(-10 * time.Second), nil, protocol.UDPSTPSetupAuthTime},
		{"another protocol version", now, func(p *protocol.UDPSTPSetup) { p.Version = 11 }, protocol.UDPSTPSetupBadVersion},
		{"control-only authentication", now, func(p *protocol.UDPSTPSetup) { p.Auth.Mode = protocol.UDPSTPAuthControl }, protocol.UDPSTPSetupBadAuthMode},
		{"jumbo datagrams", now, func(p *protocol.UDPSTPSetup) { p.Modifier = protocol.UDPSTPJumbo }, protocol.UDPSTPSetupBadJumbo},
		{"1500-byte packets", now, func(p *protocol.UDPSTPSetup) { p.Modifier = protocol.UDPSTPTraditionalMTU }, protocol.UDPSTPSetupBadMTU},
		{"two connections", now, func(p *protocol.UDPSTPSetup) { p.McCount = 2 }, protocol.UDPSTPSetupBadMulti},
	} {
		b, keys := setupRequest(sess, tc.at, tc.change)
		got := answers(pc.Dial(), b)
		if len(got) != 1 {
			t.Errorf("%s: %d datagrams", tc.name, len(got))
			continue
		}
		reply, err := protocol.ParseUDPSTPSetup(got[0], keys.Server)
		if err != nil || reply.Result != tc.want || reply.Version != protocol.UDPSTPVersion || reply.TestPort != 0 {
			t.Errorf("%s: response %+v %v", tc.name, reply, err)
		}
	}
	sess.speed.mu.Lock()
	defer sess.speed.mu.Unlock()
	if sess.speed.test != nil || sess.speed.started != 0 {
		t.Errorf("a refused request left a test: started %d", sess.speed.started)
	}
}

// The node runs its own search whatever the client asks: a fixed rate becomes a
// search from the first row, and a duration past ten seconds becomes ten.
func TestSpeedActivationNeverGrantsAFixedRate(t *testing.T) {
	s, _ := testServer(t, 10)
	pc, sess := speedServer(t, s, memClient)
	now := time.Now()
	c := pc.Dial()
	b, keys := setupRequest(sess, now, nil)
	if got := answers(c, b); len(got) != 2 {
		t.Fatalf("setup got %d datagrams", len(got))
	}
	ask := protocol.UDPSTPActivation{
		Command: protocol.UDPSTPUpstream, LowThresh: 500, UpperThresh: 900, TrialInt: 50, TestIntTime: 3600, Index: 900,
		HighSpeedDelta: 200, SlowAdjThresh: 50, SeqErrThresh: 5000, SubIntPeriod: 1000,
		Auth: protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus, UnixTime: uint32(now.Unix()), KeyID: sess.speed.keyID},
	}.Marshal(keys.Client)
	var reply protocol.UDPSTPActivation
	for _, d := range answers(c, ask[:]) { // the response, then feedback is not due before a Load PDU
		if p, err := protocol.ParseUDPSTPActivation(d, keys.Server); err == nil {
			reply = p
		}
	}
	if reply.Result != protocol.UDPSTPActivationOK || reply.Index != protocol.UDPSTPDefaultIndex || reply.TestIntTime != 10 ||
		reply.LowThresh != 30 || reply.UpperThresh != 90 || reply.SeqErrThresh != 10 || reply.SlowAdjThresh != 3 || reply.HighSpeedDelta != 10 ||
		!reply.UseOneWayDelay || !reply.IgnoreOooDup || reply.Rate != s.speedTable[0] {
		t.Fatalf("activation response %+v", reply)
	}
	// The session ends under the test: it is recorded as cut short by that.
	s.store.end(func(x *session) bool { return x == sess })
	if got := sess.speed.results(); len(got) != 1 || !got[0].Upstream || got[0].Ended != protocol.UDPEndedSession {
		t.Fatalf("recorded tests %+v", got)
	}
}

// A downstream test whose feedback does not verify gets no faster, falls silent
// after a second without valid feedback and ends as timed out.
func TestSpeedDownstreamIgnoresForgedFeedback(t *testing.T) {
	s, _ := testServer(t, 10)
	pc, sess := speedServer(t, s, memClient)
	now := time.Now()
	c := pc.Dial()
	b, keys := setupRequest(sess, now, nil)
	answers(c, b)
	auth := protocol.UDPSTPAuth{Mode: protocol.UDPSTPAuthStatus, UnixTime: uint32(now.Unix()), KeyID: sess.speed.keyID}
	ask := protocol.UDPSTPActivation{Command: protocol.UDPSTPDownstream, TrialInt: 50, TestIntTime: 10, SubIntPeriod: 1000, Index: protocol.UDPSTPDefaultIndex, Auth: auth}.Marshal(keys.Client)
	c.Write(ask[:])

	forged := protocol.UDPSTPStatus{Seq: 1, Auth: auth}.Marshal(keys.Server) // signed with the wrong key
	deadline := time.Now().Add(6 * time.Second)
	loads, last := 0, time.Now()
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		c.Write(forged[:])
		c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		if _, err := protocol.ParseUDPSTPLoad(buf[:n]); err == nil {
			loads, last = loads+1, time.Now()
		}
	}
	// The first row is one datagram every 20 ms: about fifty in the second before
	// the sender falls silent, and none of the rows above it.
	if loads < 20 || loads > 80 {
		t.Errorf("%d Load PDUs arrived", loads)
	}
	if quietFor := time.Since(last); quietFor < 3*time.Second {
		t.Errorf("the last Load PDU came %v before the end", quietFor)
	}
	got := sess.speed.results()
	if len(got) != 1 || got[0].Upstream || got[0].Ended != protocol.UDPEndedTimeout || got[0].Sent == 0 || got[0].Sent > 100*1250 {
		t.Fatalf("recorded tests %+v", got)
	}
}
