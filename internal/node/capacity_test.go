package node

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lynthar/ConnVerifier/internal/memnet"
	"github.com/Lynthar/ConnVerifier/internal/protocol"
)

func TestUDPCapacityEcho(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := testServer(t, 10)
		s.udp = true
		lim := DefaultInviteLimits
		lim.MaxStampRate, lim.MaxConnections, lim.MaxDialRate = 0, 9, 1
		inv, err := CreateInvite(s.cfg.stateDir, "echo", []string{"192.0.2.10:7443"}, 7443, lim)
		if err != nil {
			t.Fatal(err)
		}
		pc := memnet.NewPacketConn("192.0.2.10:7443")
		defer pc.Close()
		go s.reflect(t.Context(), pc)
		open := func(from string) *reflectorFixture {
			t.Helper()
			const body = `{"check":"udp-capacity","want":{"connections":100,"dial_rate":10,"idle_timeout_s":60,"stamp_rate":100}}`
			r := httptest.NewRequest(http.MethodPost, protocol.PathSessions, strings.NewReader(body))
			f := &reflectorFixture{s: s, pc: pc, token: protocol.EncodeID(inv.Token[:])}
			r.Header.Set("Authorization", "Bearer "+f.token)
			r.RemoteAddr = from
			w := httptest.NewRecorder()
			s.routes().ServeHTTP(w, r)
			if w.Code != http.StatusCreated || protocol.DecodeJSON(w.Body, &f.resp) != nil ||
				f.resp.Stamp == nil || f.resp.Granted.StampRate != 4 {
				t.Fatalf("echo grant from %s: %d %+v", from, w.Code, f.resp.Granted)
			}
			secret, _ := f.resp.SecretBytes()
			f.key = protocol.EchoKey(secret)
			return f
		}

		f := open("[::ffff:192.0.2.200]:51234")
		req := protocol.Hold{Kind: protocol.HoldEchoRequest, SSID: f.resp.Stamp.SSID}
		c := pc.Dial()
		secret, _ := f.resp.SecretBytes()
		sendHold(t, c, req, protocol.HoldKey(secret))
		sendHold(t, c, protocol.Hold{Kind: protocol.HoldRequest, SSID: req.SSID}, f.key)
		f.send(t, c, 1, f.key, req.SSID)
		f.send(t, c, 2, protocol.StampKey(secret), req.SSID)
		if p, ok := receiveHold(t, c, f.key, time.Millisecond); ok {
			t.Fatalf("answered an invalid echo request: %+v", p)
		}
		for seq := range uint32(4) {
			mapping := pc.Dial()
			req.Seq = seq
			sendHold(t, mapping, req, f.key)
			expectHold(t, mapping, f.key, req, protocol.HoldEchoReply)
			mapping.Close()
		}
		sendHold(t, c, req, f.key)
		if p, ok := receiveHold(t, c, f.key, time.Millisecond); ok {
			t.Fatalf("answered over the echo rate: %+v", p)
		}
		if end := f.end(t); *end.Stamp != (protocol.StampCounts{Received: 4, OverRate: 1}) || end.ListenDrops != nil {
			t.Fatalf("DELETE echo counts: %+v, listen drops %v", end.Stamp, end.ListenDrops)
		}
		time.Sleep(time.Second) // a live session would have a full bucket again
		sendHold(t, c, req, f.key)
		if p, ok := receiveHold(t, c, f.key, time.Millisecond); ok {
			t.Fatalf("ended echo session answered: %+v", p)
		}

		other := open("198.51.100.7:51234")
		req.SSID = other.resp.Stamp.SSID
		sendHold(t, c, req, other.key)
		if p, ok := receiveHold(t, c, other.key, time.Millisecond); ok {
			t.Fatalf("answered an echo from another IP: %+v", p)
		}
		if end := other.end(t); *end.Stamp != (protocol.StampCounts{OtherAddr: 1}) {
			t.Fatalf("DELETE after an echo from another IP: %+v", end.Stamp)
		}
	})
}

func TestCapacityAllowance(t *testing.T) {
	now := time.Now()
	st := newStore(100, 8, 1, now)
	lim := DefaultInviteLimits
	lim.MaxDialRate = 20
	a, reason := st.create("a", lim, want(1), memClient, protocol.CheckTCPCapacity, "", now)
	if reason != "" {
		t.Fatal(reason)
	}
	st.create("b", lim, want(1), memClient, protocol.CheckTCPCapacity, "", now)
	st.create("c", lim, want(1), memClient, protocol.CheckUDPCapacity, "", now)
	st.create("d", lim, want(1), memClient, protocol.CheckTCPCapacity, "", now.Add(-48*time.Hour))
	if n := st.capacityAllowance(memClient); n != 120 {
		t.Errorf("allowance with two live TCP sessions = %d, want 120", n)
	}
	if n := st.capacityAllowance(netip.MustParseAddr("192.0.2.201")); n != 0 {
		t.Errorf("allowance for another IP = %d, want 0", n)
	}
	st.end(func(sess *session) bool { return sess == a })
	if n := st.capacityAllowance(memClient); n != 60 {
		t.Errorf("allowance after ending one TCP session = %d, want 60", n)
	}
}
