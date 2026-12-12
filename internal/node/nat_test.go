package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/netx"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

// natFixture is a node serving nat sessions on loopback: the STAMP socket, the
// speed-test socket as the second port, and a third socket standing in for the
// alternate address (one loopback address is all every platform has).
type natFixture struct {
	s       *server
	token   string
	main    net.PacketConn
	port    net.PacketConn
	alt     net.PacketConn
	resp    protocol.SessionResponse
	key     []byte
	secret  []byte
	session string
}

func newNATFixture(t *testing.T) *natFixture {
	t.Helper()
	s, inv := testServer(t, 10)
	s.udp = true
	f := &natFixture{s: s, token: protocol.EncodeID(inv.Token[:])}
	ctx, cancel := context.WithCancel(context.Background())
	listen := func() net.PacketConn {
		pc, err := netx.ListenPacket(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return pc
	}
	f.main, f.port, f.alt = listen(), listen(), listen()
	s.speedPort = addrPort(f.port.LocalAddr())
	if err := s.natSockets(Sockets{STAMP: f.main, Speed: f.port, Alt: []net.PacketConn{f.alt}}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 3)
	go func() { s.reflect(ctx, f.main); done <- struct{}{} }()
	go func() { s.serveSpeed(ctx, f.port); done <- struct{}{} }()
	go func() { s.serveAlt(ctx, f.alt); done <- struct{}{} }()
	t.Cleanup(func() {
		cancel()
		for _, pc := range []net.PacketConn{f.main, f.port, f.alt} {
			pc.Close()
		}
		for range 3 {
			<-done
		}
		s.wg.Wait()
	})
	return f
}

const natBody = `{"client":{"name":"t","version":"v"},"check":"nat",` +
	`"want":{"connections":1,"dial_rate":1,"duration_s":60,"idle_timeout_s":60,"stamp_rate":100}}`

func (f *natFixture) request(t *testing.T, method, path, from, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.RemoteAddr = from
	w := httptest.NewRecorder()
	f.s.routes().ServeHTTP(w, r)
	return w
}

func (f *natFixture) open(t *testing.T, from string) {
	t.Helper()
	w := f.request(t, http.MethodPost, protocol.PathSessions, from, natBody)
	f.resp = protocol.SessionResponse{}
	if w.Code != http.StatusCreated || protocol.DecodeJSON(w.Body, &f.resp) != nil || f.resp.Stamp == nil || f.resp.NAT == nil {
		t.Fatalf("nat session: %d %s", w.Code, w.Body)
	}
	f.secret, _ = f.resp.SecretBytes()
	f.key = protocol.NATKey(f.secret)
	f.session = protocol.PathSessions + "/" + f.resp.SessionID
}

func (f *natFixture) client(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := netx.ListenPacket(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*net.UDPConn)
}

func (f *natFixture) send(t *testing.T, c *net.UDPConn, to net.PacketConn, p protocol.NAT) {
	t.Helper()
	p.SSID = f.resp.Stamp.SSID
	if _, err := c.WriteTo(p.Marshal(f.key), to.LocalAddr()); err != nil {
		t.Fatal(err)
	}
}

// receive reads nat datagrams until one has come quiet for wait.
func (f *natFixture) receive(t *testing.T, c *net.UDPConn, wait time.Duration) []protocol.NAT {
	t.Helper()
	var got []protocol.NAT
	buf := make([]byte, 2048)
	for {
		c.SetReadDeadline(time.Now().Add(wait))
		n, _, err := c.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		p, err := protocol.ParseNAT(buf[:n], f.key)
		if err != nil {
			t.Fatalf("unverifiable datagram: %v", err)
		}
		got = append(got, p)
	}
}

func TestNATGrant(t *testing.T) {
	f := newNATFixture(t)
	f.open(t, "127.0.0.1:5000")
	g := f.resp.NAT
	if g.Port != f.s.speedPort || g.Alt != f.alt.LocalAddr().String() || g.Downs != protocol.MaxNATDowns ||
		g.Filters != protocol.MaxNATFilters || g.MSS != 0 || f.resp.Granted.StampRate != natSessionRate {
		t.Fatalf("grant = %+v, stamp rate %d", g, f.resp.Granted.StampRate)
	}
	f.open(t, "[2001:db8::7]:5000")
	if f.resp.NAT.Alt != "" {
		t.Fatalf("an IPv6 session was granted the IPv4 alternate %q", f.resp.NAT.Alt)
	}
}

func TestNATMappingAndSize(t *testing.T) {
	f := newNATFixture(t)
	f.open(t, "127.0.0.1:5000")
	c := f.client(t)
	self := udpAddrPort(c.LocalAddr())
	for i, to := range []net.PacketConn{f.main, f.port, f.alt} {
		f.send(t, c, to, protocol.NAT{Kind: protocol.NATMapRequest, Seq: uint32(i)})
		got := f.receive(t, c, 200*time.Millisecond)
		want := protocol.NAT{Kind: protocol.NATMapReply, Via: byte(i), SSID: f.resp.Stamp.SSID, Seq: uint32(i), Addr: self}
		if len(got) != 1 || got[0] != want {
			t.Fatalf("map request %d: %+v", i, got)
		}
	}

	f.send(t, c, f.main, protocol.NAT{Kind: protocol.NATSizeProbe, Seq: 7, Size: 1000})
	if got := f.receive(t, c, 200*time.Millisecond); len(got) != 1 || got[0].Kind != protocol.NATSizeAck || got[0].Size != 1000 {
		t.Fatalf("size ack: %+v", got)
	}
	f.send(t, c, f.port, protocol.NAT{Kind: protocol.NATSizeProbe, Seq: 8, Size: 1000})
	if got := f.receive(t, c, 100*time.Millisecond); len(got) != 0 {
		t.Fatalf("a size probe was answered off the STAMP port: %+v", got)
	}
	f.send(t, c, f.main, protocol.NAT{Kind: protocol.NATSizeRequest, Seq: 9, Size: 1200})
	got := f.receive(t, c, 200*time.Millisecond)
	wantMTU := uint16(protocol.NATMTUUnknown)
	if f.s.nat.seesICMP {
		wantMTU = protocol.NATMTUNone
	}
	if len(got) != 1 || got[0].Kind != protocol.NATSizeDown || got[0].Size != 1200 || got[0].MTU != wantMTU {
		t.Fatalf("size down: %+v", got)
	}

	end := f.request(t, http.MethodDelete, f.session, "127.0.0.1:5000", "")
	var e protocol.SessionEnd
	if json.Unmarshal(end.Body.Bytes(), &e) != nil || e.Stamp == nil || e.Stamp.Received != 5 {
		t.Fatalf("end = %d %s", end.Code, end.Body)
	}
}

func TestNATFilterProbes(t *testing.T) {
	f := newNATFixture(t)
	f.open(t, "127.0.0.1:5000")
	c := f.client(t)
	f.send(t, c, f.main, protocol.NAT{Kind: protocol.NATFilterRequest, Seq: 3})
	per := map[byte]int{}
	for _, p := range f.receive(t, c, time.Second) {
		if p.Kind != protocol.NATFilterProbe || p.Seq != 3 {
			t.Fatalf("filter probe: %+v", p)
		}
		per[p.Via]++
	}
	if per[protocol.NATViaMain] != filterRounds || per[protocol.NATViaPort] != filterRounds || per[protocol.NATViaAddr] != filterRounds {
		t.Fatalf("filter probes per socket: %v", per)
	}
	f.send(t, c, f.port, protocol.NAT{Kind: protocol.NATFilterRequest, Seq: 4})
	if got := f.receive(t, c, 200*time.Millisecond); len(got) != 0 {
		t.Fatalf("a filter request was answered off the STAMP port: %+v", got)
	}
}

func TestNATAnswersOnlyTheSessionsIP(t *testing.T) {
	f := newNATFixture(t)
	f.open(t, "192.0.2.9:5000")
	c := f.client(t)
	f.send(t, c, f.main, protocol.NAT{Kind: protocol.NATMapRequest})
	f.send(t, c, f.main, protocol.NAT{Kind: protocol.NATSizeRequest, Size: 1400})
	if got := f.receive(t, c, 200*time.Millisecond); len(got) != 0 {
		t.Fatalf("answered another IP: %+v", got)
	}
	if st := f.s.store.stampSession(f.resp.Stamp.SSID, time.Now()).stamp.counts(); st.OtherAddr != 2 {
		t.Fatalf("counts = %+v", st)
	}
}

func TestNATBudgets(t *testing.T) {
	n := newNATState(100, false, time.Now())
	for range protocol.MaxNATDowns {
		if !n.take(&n.downs) {
			t.Fatal("a size down within the budget was refused")
		}
	}
	if n.take(&n.downs) {
		t.Fatal("a size down past the budget was granted")
	}
	if !n.takeCallback() || n.takeCallback() {
		t.Fatal("a session got other than one callback")
	}
	n.seesICMP = true
	for _, mtu := range []int{1400, 1480, 0, 1280} {
		n.noteMTU(mtu)
	}
	if n.seen() != 1280 {
		t.Fatalf("least MTU seen = %d", n.seen())
	}
}

func TestNATCallback(t *testing.T) {
	f := newNATFixture(t)
	f.open(t, "127.0.0.1:5000")
	ln, err := netx.Listen(t.Context(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := addrPort(ln.Addr())
	udp, err := netx.ListenPacket(t.Context(), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String())
	if err != nil {
		t.Skipf("no UDP socket on the listener's port: %v", err)
	}
	defer udp.Close()
	token := protocol.NATToken(f.secret)
	gotTCP := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			gotTCP <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		gotTCP <- b
	}()

	body := `{"port":` + strconv.Itoa(port) + `}`
	if w := f.request(t, http.MethodPost, f.session+protocol.CallbackPath, "192.0.2.9:6000", body); w.Code != http.StatusForbidden {
		t.Fatalf("callback asked from another IP: %d %s", w.Code, w.Body)
	}
	w := f.request(t, http.MethodPost, f.session+protocol.CallbackPath, "127.0.0.1:6000", body)
	var resp protocol.CallbackResponse
	if w.Code != http.StatusOK || protocol.DecodeJSON(w.Body, &resp) != nil ||
		resp != (protocol.CallbackResponse{TCP: protocol.CallbackConnected, UDP: protocol.NATCallbackDatagrams}) {
		t.Fatalf("callback = %d %s", w.Code, w.Body)
	}
	if b := <-gotTCP; string(b) != string(token[:]) {
		t.Fatalf("TCP callback carried %x", b)
	}
	buf := make([]byte, 64)
	udp.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := udp.ReadFrom(buf); err != nil || string(buf[:n]) != string(token[:]) {
		t.Fatalf("UDP callback: %x, %v", buf[:n], err)
	}
	if w := f.request(t, http.MethodPost, f.session+protocol.CallbackPath, "127.0.0.1:6000", body); w.Code != http.StatusTooManyRequests {
		t.Fatalf("second callback: %d %s", w.Code, w.Body)
	}
}

func TestNATCallbackRefused(t *testing.T) {
	ln, err := netx.Listen(t.Context(), "127.0.0.1:0", 0)
	if err != nil {
		t.Fatal(err)
	}
	closed := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	if got := callbackTCP(t.Context(), netip.Addr{}, closed, [32]byte{}); got != protocol.CallbackRefused {
		t.Fatalf("callback to a closed port = %s", got)
	}
}
