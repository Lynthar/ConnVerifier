package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

type idleFixture struct {
	s           *server
	credentials session
	token, path string
	ssid        uint16
	key         []byte
	pc          *memnet.PacketConn
	stop        func()
}

func newIdleFixture(t *testing.T, conns int, udp bool) *idleFixture {
	t.Helper()
	s, inv := testServer(t, conns)
	s.udp, s.store.ports = udp, true
	f := &idleFixture{s: s, token: protocol.EncodeID(inv.Token[:])}
	limits := want(conns)
	limits.DurationS = 60
	limits.StampRate, limits.PortRate, limits.LoadBytes, limits.LoadConnections = 1, 10, 1000, 2
	body, err := json.Marshal(protocol.SessionRequest{Check: protocol.CheckStability, Want: limits})
	if err != nil {
		t.Fatal(err)
	}
	w := apiRequest(t, s, "POST", protocol.PathSessions, f.token, string(body))
	var grant protocol.SessionResponse
	if w.Code != http.StatusCreated || protocol.DecodeJSON(w.Body, &grant) != nil {
		t.Fatalf("stability grant: %d %s", w.Code, w.Body)
	}
	if grant.Load != nil || grant.Ports != nil || (grant.Stamp != nil) != udp || (grant.Granted.StampRate > 0) != udp {
		t.Fatalf("unexpected grants: %+v", grant.Granted)
	}
	f.credentials.id, _ = grant.ID()
	f.credentials.secret, _ = grant.SecretBytes()
	f.path = protocol.PathSessions + "/" + grant.SessionID
	sk := Sockets{TCP: memnet.NewListener()}
	if udp {
		f.ssid = grant.Stamp.SSID
		f.key = protocol.HoldKey(f.credentials.secret)
		f.pc = memnet.NewPacketConn("192.0.2.10:7443")
		sk.STAMP = f.pc
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.serve(ctx, sk) }()
	f.stop = func() { cancel(); <-done }
	t.Cleanup(f.stop)
	return f
}

func (f *idleFixture) dial(t *testing.T) net.Conn {
	t.Helper()
	c, _ := dataPipe(t, f.s, &f.credentials)
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	t.Cleanup(func() { c.Close() })
	return c
}

func sendFrame(t *testing.T, c net.Conn, p protocol.Frame) {
	t.Helper()
	if err := protocol.WriteFrame(c, p); err != nil {
		t.Fatal(err)
	}
}

func (f *idleFixture) idle(t *testing.T, seq uint64, ms uint32) net.Conn {
	t.Helper()
	c := f.dial(t)
	readFrame(t, c, protocol.TypeAccept)
	sendFrame(t, c, protocol.Frame{Type: protocol.TypeIdle, Seq: seq, IdleTimeoutMs: ms})
	return c
}

func (f *idleFixture) result(t *testing.T) protocol.IdleResponse {
	t.Helper()
	r := httptest.NewRequest("GET", f.path+protocol.IdlePath, nil)
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.RemoteAddr = "[::ffff:203.0.113.7]:51234"
	w := httptest.NewRecorder()
	f.s.routes().ServeHTTP(w, r)
	var got protocol.IdleResponse
	if w.Code != http.StatusOK || protocol.DecodeJSONUpTo(w.Body, &got, protocol.MaxIdleBody) != nil {
		t.Fatalf("GET idle: %d %s", w.Code, w.Body)
	}
	if got.Client != "203.0.113.7:51234" || got.TCP == nil || got.UDP == nil {
		t.Fatalf("GET idle: %+v", got)
	}
	return got
}

func TestIdleProbeOutcomes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 4, false)
		start := time.Now()
		ack := f.idle(t, 4, 1000)
		silent := f.idle(t, 3, 1000)
		closed := f.idle(t, 2, 1000)
		f.idle(t, 1, 1000).Close()
		synctest.Wait()
		if got := f.result(t).TCP; len(got) != 4 || got[3].Outcome != protocol.IdlePending || got[3].ProbeSentMs != 0 {
			t.Fatalf("before probes: %+v", got)
		}
		time.Sleep(600 * time.Millisecond)
		sendFrame(t, ack, protocol.Frame{Type: protocol.TypePing, Seq: 7})
		readFrame(t, ack, protocol.TypePong)
		if p := readFrame(t, silent, protocol.TypeProbe); p.Seq != 3 || time.Since(start) != time.Second {
			t.Fatalf("first probe %+v at %v", p, time.Since(start))
		}
		readFrame(t, closed, protocol.TypeProbe)
		closed.Close()
		sendFrame(t, silent, protocol.Frame{Type: protocol.TypeProbeAck, Seq: 99})

		// A partial PING at the probe deadline must finish in the ACK window.
		ping := protocol.Frame{Type: protocol.TypePing, Seq: 8}.Append(nil)
		if _, err := ack.Write(ping[:5]); err != nil {
			t.Fatal(err)
		}
		if p := readFrame(t, ack, protocol.TypeProbe); p.Seq != 4 || time.Since(start) != 1600*time.Millisecond {
			t.Fatalf("probe after last whole frame: %+v at %v", p, time.Since(start))
		}
		if _, err := ack.Write(ping[5:]); err != nil {
			t.Fatal(err)
		}
		readFrame(t, ack, protocol.TypePong)
		sendFrame(t, ack, protocol.Frame{Type: protocol.TypeProbeAck, Seq: 4})
		sendFrame(t, ack, protocol.Frame{Type: protocol.TypePing, Seq: 9})
		readFrame(t, ack, protocol.TypePong)
		time.Sleep(29 * time.Second)
		if got := f.result(t).TCP[2]; got.Outcome != protocol.IdlePending {
			t.Fatalf("before ACK deadline: %+v", got)
		}
		time.Sleep(400 * time.Millisecond)
		synctest.Wait()
		want := []protocol.TCPIdle{
			{Seq: 1, IdleMs: 1000, Outcome: protocol.IdleClosed},
			{Seq: 2, IdleMs: 1000, ProbeSentMs: start.UnixMilli() + 1000, Outcome: protocol.IdleClosed},
			{Seq: 3, IdleMs: 1000, ProbeSentMs: start.UnixMilli() + 1000, Outcome: protocol.IdleSilent},
			{Seq: 4, IdleMs: 1000, ProbeSentMs: start.UnixMilli() + 1600, Outcome: protocol.IdleAcked},
		}
		if got := f.result(t).TCP; !slices.Equal(got, want) {
			t.Fatalf("outcomes: %+v; want %+v", got, want)
		}
		sendFrame(t, ack, protocol.Frame{Type: protocol.TypeIdle, Seq: 5, IdleTimeoutMs: 1000})
		if _, err := protocol.ReadFrame(ack); err != io.EOF {
			t.Fatalf("second IDLE after ACK: %v", err)
		}
	})
}

func TestIdleLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 2, false)
		for _, ms := range []uint32{300, 999, 30001, ^uint32(0)} {
			c := f.idle(t, 1, ms)
			if p := readFrame(t, c, protocol.TypeClose); p.Reason != protocol.ReasonQuota {
				t.Fatalf("IDLE %d: %+v", ms, p)
			}
		}
		for seq := range uint64(protocol.MaxIdleTCP) {
			c := f.idle(t, seq, 30000)
			sendFrame(t, c, protocol.Frame{Type: protocol.TypeIdle, IdleTimeoutMs: 1000})
			if _, err := protocol.ReadFrame(c); err != io.EOF {
				t.Fatalf("repeated IDLE: %v", err)
			}
		}
		c := f.idle(t, 64, 30000)
		if p := readFrame(t, c, protocol.TypeClose); p.Reason != protocol.ReasonQuota {
			t.Fatalf("65th IDLE: %+v", p)
		}
		if n := len(f.result(t).TCP); n != protocol.MaxIdleTCP {
			t.Fatalf("retained %d TCP records", n)
		}
	})
}

func TestPendingIdleSurvivesReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 2, false)
		first := f.idle(t, 1, 1000)
		time.Sleep(time.Millisecond)
		ordinary := f.dial(t)
		readFrame(t, ordinary, protocol.TypeAccept)
		second := f.idle(t, 2, 2000)
		if p := readFrame(t, ordinary, protocol.TypeClose); p.Reason != protocol.ReasonReplaced {
			t.Fatalf("ordinary connection: %+v", p)
		}
		readFrame(t, first, protocol.TypeProbe)
		if p := readFrame(t, f.dial(t), protocol.TypeReject); p.Reason != protocol.ReasonQuota {
			t.Fatalf("both pending: %+v", p)
		}
		sendFrame(t, first, protocol.Frame{Type: protocol.TypeProbeAck, Seq: 1})
		synctest.Wait()
		readFrame(t, f.dial(t), protocol.TypeAccept)
		if p := readFrame(t, first, protocol.TypeClose); p.Reason != protocol.ReasonReplaced {
			t.Fatalf("completed connection: %+v", p)
		}
		readFrame(t, second, protocol.TypeProbe)
	})
}

// resetPipe exposes the socket errors of an established TCP connection on a pipe.
type resetPipe struct {
	net.Conn
	resetWrite bool
}

func resetError() error {
	if runtime.GOOS == "windows" {
		return syscall.Errno(10054)
	}
	return syscall.ECONNRESET
}

func (c resetPipe) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == io.EOF {
		err = &net.OpError{Op: "read", Net: "tcp", Err: resetError()}
	}
	return n, err
}

func (c resetPipe) Write(b []byte) (int, error) {
	if c.resetWrite && b[0] == byte(protocol.TypeProbe) {
		return 0, &net.OpError{Op: "write", Net: "tcp", Err: resetError()}
	}
	return c.Conn.Write(b)
}

func TestIdleReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 1, false)
		for seq, phase := range []string{"before probe", "writing probe", "waiting for ACK"} {
			c, srv := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.s.serveData(resetPipe{srv, phase == "writing probe"}, func() {})
			}()
			c.Write(protocol.NewHello(f.credentials.secret, f.credentials.id, [16]byte{}).MarshalBinary())
			readFrame(t, c, protocol.TypeAccept)
			sendFrame(t, c, protocol.Frame{Type: protocol.TypeIdle, Seq: uint64(seq), IdleTimeoutMs: 1000})
			if phase == "waiting for ACK" {
				readFrame(t, c, protocol.TypeProbe)
			}
			if phase != "writing probe" {
				c.Close()
			}
			<-done
			c.Close()
		}
		got := f.result(t).TCP
		if len(got) != 3 || got[0].Outcome != protocol.IdleClosed || got[0].ProbeSentMs != 0 ||
			got[1].Outcome != protocol.IdleReset || got[1].ProbeSentMs != 0 ||
			got[2].Outcome != protocol.IdleReset || got[2].ProbeSentMs == 0 {
			t.Fatalf("reset outcomes: %+v", got)
		}
	})
}

func sendHold(t *testing.T, c net.Conn, p protocol.Hold, key []byte) {
	t.Helper()
	b := p.Marshal(key)
	if _, err := c.Write(b[:]); err != nil {
		t.Fatal(err)
	}
}

func receiveHold(t *testing.T, c net.Conn, key []byte, wait time.Duration) (protocol.Hold, bool) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(wait))
	var b [protocol.HoldLen + 1]byte
	n, err := c.Read(b[:])
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return protocol.Hold{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.ParseHold(b[:n], key)
	if err != nil {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	return got, true
}

func expectHold(t *testing.T, c net.Conn, key []byte, req protocol.Hold, kind byte) {
	t.Helper()
	req.Kind = kind
	req.Addr = netip.MustParseAddrPort(c.LocalAddr().String())
	if got, ok := receiveHold(t, c, key, 3*time.Second); !ok || got != req {
		t.Fatalf("HOLD %+v, received %t; want %+v", got, ok, req)
	}
}

func TestHoldRefreshAndOutcomes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 1, true)
		f.idle(t, 2, 1000).Close()
		old, current := f.pc.Dial(), f.pc.Dial()
		req := protocol.Hold{Kind: protocol.HoldRequest, SSID: f.ssid, Seq: 5, IdleMs: 1000}
		sendHold(t, old, req, f.key)
		expectHold(t, old, f.key, req, protocol.HoldAck)
		time.Sleep(750 * time.Millisecond)
		start := time.Now()
		sendHold(t, current, req, f.key)
		expectHold(t, current, f.key, req, protocol.HoldAck)
		if p, ok := receiveHold(t, old, f.key, 500*time.Millisecond); ok {
			t.Fatalf("stale mapping probed: %+v", p)
		}
		for i := 1; i <= 3; i++ {
			expectHold(t, current, f.key, req, protocol.HoldProbe)
			if elapsed := time.Since(start); elapsed != time.Duration(i)*time.Second {
				t.Fatalf("probe %d after refresh at %v", i, elapsed)
			}
		}
		got := f.result(t)
		want := protocol.UDPIdle{Seq: 5, IdleMs: 1000, Requests: 2, ProbesSent: 3,
			FirstSentMs: start.UnixMilli() + 1000, LastSentMs: start.UnixMilli() + 3000}
		if !slices.Equal(got.UDP, []protocol.UDPIdle{want}) || len(got.TCP) != 1 || got.TCP[0].Outcome != protocol.IdleClosed {
			t.Fatalf("combined results: %+v", got)
		}
		for range 2 {
			sendHold(t, current, req, f.key)
			expectHold(t, current, f.key, req, protocol.HoldAck)
		}
		sendHold(t, current, req, f.key)
		if p, ok := receiveHold(t, current, f.key, 4*time.Second); ok {
			t.Fatalf("extra acknowledgement or probe: %+v", p)
		}
		if got := f.result(t).UDP[0]; got.Requests != 4 || got.ProbesSent != 3 {
			t.Fatalf("late retries: %+v", got)
		}
	})
}

func TestHoldAdmissionAndSessionEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 1, true)
		c := f.pc.Dial()
		req := protocol.Hold{Kind: protocol.HoldRequest, SSID: f.ssid, IdleMs: 50000}
		sendHold(t, c, req, protocol.StampKey(f.credentials.secret))
		for _, ms := range []uint32{999, 50001, ^uint32(0)} {
			bad := req
			bad.IdleMs = ms
			sendHold(t, c, bad, f.key)
		}
		bad := req
		bad.Kind = protocol.HoldAck
		sendHold(t, c, bad, f.key)
		if p, ok := receiveHold(t, c, f.key, 100*time.Millisecond); ok {
			t.Fatalf("invalid request answered: %+v", p)
		}
		for seq := uint32(protocol.MaxIdleUDP); seq > 0; seq-- {
			req.Seq = seq
			sendHold(t, c, req, f.key)
			expectHold(t, c, f.key, req, protocol.HoldAck)
		}
		req.Seq = 33
		sendHold(t, c, req, f.key)
		if p, ok := receiveHold(t, c, f.key, 100*time.Millisecond); ok {
			t.Fatalf("33rd mapping answered: %+v", p)
		}
		got := f.result(t).UDP
		if len(got) != protocol.MaxIdleUDP {
			t.Fatalf("got %d mappings", len(got))
		}
		for i, m := range got {
			if m.Seq != uint32(i+1) || m.Requests != 1 || m.ProbesSent != 0 || m.FirstSentMs != 0 || m.LastSentMs != 0 {
				t.Fatalf("pending mapping %d: %+v", i, m)
			}
		}
		key := protocol.StampKey(f.credentials.secret)
		stamp := protocol.StampSender{SSID: f.ssid}.Marshal(key)
		c.Write(stamp[:])
		if _, ok := reply(t, c, key); !ok {
			t.Fatal("HOLD consumed the STAMP grant")
		}
		w := apiRequest(t, f.s, "DELETE", f.path, f.token, "")
		var end protocol.SessionEnd
		if w.Code != http.StatusOK || protocol.DecodeJSON(w.Body, &end) != nil ||
			end.Stamp == nil || *end.Stamp != (protocol.StampCounts{Received: 1}) {
			t.Fatalf("end: %d, STAMP %+v", w.Code, end.Stamp)
		}
		if p, ok := receiveHold(t, c, f.key, time.Minute); ok {
			t.Fatalf("ended session sent %+v", p)
		}
	})
}

func TestIdleSessionScope(t *testing.T) {
	f := newReflectorFixture(t, 10)
	c := f.pc.Dial()
	secret, _ := f.resp.SecretBytes()
	id, _ := f.resp.ID()
	tcp, done := dataPipe(t, f.s, &session{id: id, secret: secret})
	defer tcp.Close()
	readFrame(t, tcp, protocol.TypeAccept)
	sendFrame(t, tcp, protocol.Frame{Type: protocol.TypeIdle, IdleTimeoutMs: 1000})
	if _, err := protocol.ReadFrame(tcp); err != io.EOF {
		t.Fatalf("baseline received IDLE: %v", err)
	}
	<-done
	key := protocol.HoldKey(secret)
	sendHold(t, c, protocol.Hold{Kind: protocol.HoldRequest, SSID: f.resp.Stamp.SSID, IdleMs: 1000}, key)
	if p, ok := receiveHold(t, c, key, 100*time.Millisecond); ok {
		t.Fatalf("baseline session answered %+v", p)
	}
	path := protocol.PathSessions + "/" + f.resp.SessionID + protocol.IdlePath
	other, err := CreateInvite(f.s.cfg.stateDir, "other", []string{"192.0.2.10:7443"}, 0, DefaultInviteLimits)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		token string
		code  int
		why   string
	}{
		{"", http.StatusUnauthorized, protocol.ErrReasonAuth},
		{protocol.EncodeID(other.Token[:]), http.StatusNotFound, protocol.ErrReasonBadRequest},
		{f.token, http.StatusBadRequest, protocol.ErrReasonBadRequest},
	} {
		w := apiRequest(t, f.s, "GET", path, tt.token, "")
		var e protocol.ErrorResponse
		if w.Code != tt.code || protocol.DecodeJSON(w.Body, &e) != nil || e.Reason != tt.why {
			t.Fatalf("GET idle: %d %q; want %d %q", w.Code, e.Reason, tt.code, tt.why)
		}
	}
}

func TestHoldExpiresWithSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newIdleFixture(t, 1, true)
		c := f.pc.Dial()
		time.Sleep(59 * time.Second)
		req := protocol.Hold{Kind: protocol.HoldRequest, SSID: f.ssid, Seq: 1, IdleMs: 1000}
		sendHold(t, c, req, f.key)
		expectHold(t, c, f.key, req, protocol.HoldAck)
		if p, ok := receiveHold(t, c, f.key, 4*time.Second); ok {
			t.Fatalf("expired session sent %+v", p)
		}
		if w := apiRequest(t, f.s, "GET", f.path+protocol.IdlePath, f.token, ""); w.Code != http.StatusNotFound {
			t.Fatalf("expired session: %d", w.Code)
		}
	})
}

// bubbleGoroutines counts the goroutines of the synctest bubble it runs in, with their
// stacks: runtime.NumGoroutine counts the whole process, a finalizer running elsewhere too.
func bubbleGoroutines(t *testing.T) (int, []byte) {
	b := make([]byte, 1<<20)
	b = b[:runtime.Stack(b, true)]
	n := bytes.Count(b, []byte(", synctest bubble "))
	if n == 0 {
		t.Fatalf("the goroutine dump marks no synctest bubble, not even the caller's:\n%s", b)
	}
	return n, b
}

func TestIdleShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, _ := bubbleGoroutines(t)
		f := newIdleFixture(t, 1, true)
		c := f.pc.Dial()
		req := protocol.Hold{Kind: protocol.HoldRequest, SSID: f.ssid, Seq: 8, IdleMs: 1000}
		sendHold(t, c, req, f.key)
		expectHold(t, c, f.key, req, protocol.HoldAck)
		expectHold(t, c, f.key, req, protocol.HoldProbe)
		tcp := f.idle(t, 1, 1000)
		go f.stop()
		if p := readFrame(t, tcp, protocol.TypeClose); p.Reason != protocol.ReasonShuttingDown {
			t.Fatalf("shutdown: %+v", p)
		}
		f.stop()
		if p, ok := receiveHold(t, c, f.key, 4*time.Second); ok {
			t.Fatalf("stopped node sent %+v", p)
		}
		synctest.Wait()
		if n, dump := bubbleGoroutines(t); n > base {
			t.Fatalf("%d goroutines after shutdown, baseline %d\n%s", n, base, dump)
		}
	})
}
