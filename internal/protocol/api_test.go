package protocol

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func validRequest() string {
	return `{"client":{"name":"connverifier","version":"v0"},"check":"tcp-capacity",` +
		`"want":{"connections":100,"dial_rate":10,"duration_s":0,"idle_timeout_s":60}}`
}

func TestDecodeSessionRequest(t *testing.T) {
	var r SessionRequest
	if err := DecodeJSON(strings.NewReader(validRequest()), &r); err != nil {
		t.Fatal(err)
	}
	if r.Want.Connections != 100 || r.Check != "tcp-capacity" {
		t.Fatalf("decoded %+v", r)
	}
	quic := strings.Replace(validRequest(), `"check":"tcp-capacity"`, `"check":"load","transport":"quic"`, 1)
	if err := DecodeJSON(strings.NewReader(quic), &r); err != nil || r.Transport != TransportQUIC {
		t.Fatalf("a QUIC load request: %+v, %v", r, err)
	}
}

func TestDecodeJSONRejects(t *testing.T) {
	tests := map[string]string{
		"oversized":            `{"check":"` + strings.Repeat("x", MaxBody) + `"}`,
		"trailing data":        validRequest() + `{}`,
		"not JSON":             `{`,
		"zero connections":     strings.Replace(validRequest(), `"connections":100`, `"connections":0`, 1),
		"too many connections": strings.Replace(validRequest(), `"connections":100`, `"connections":1000001`, 1),
		"negative duration":    strings.Replace(validRequest(), `"duration_s":0`, `"duration_s":-1`, 1),
		"long version":         strings.Replace(validRequest(), `"version":"v0"`, `"version":"`+strings.Repeat("v", 65)+`"`, 1),
		"load without conns":   strings.Replace(validRequest(), `"idle_timeout_s":60`, `"idle_timeout_s":60,"load_bytes":1000`, 1),
		"negative load bytes":  strings.Replace(validRequest(), `"idle_timeout_s":60`, `"idle_timeout_s":60,"load_bytes":-1,"load_connections":1`, 1),
		"unknown transport":    strings.Replace(validRequest(), `"check":"tcp-capacity"`, `"check":"load","transport":"sctp"`, 1),
		"quic but not load":    strings.Replace(validRequest(), `"check":"tcp-capacity"`, `"check":"tcp-capacity","transport":"quic"`, 1),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			var r SessionRequest
			if err := DecodeJSON(strings.NewReader(body), &r); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
}

func TestSessionResponseValidate(t *testing.T) {
	ok := SessionResponse{
		SessionID:    EncodeID(make([]byte, 16)),
		Secret:       EncodeID(make([]byte, 32)),
		ExpiresAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ObservedAddr: "198.51.100.7:51234",
		Granted:      Limits{Connections: 5, DialRate: 5, DurationS: 60, IdleTimeoutS: 60},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
	mutations := map[string]func(*SessionResponse){
		"short session id":      func(r *SessionResponse) { r.SessionID = EncodeID(make([]byte, 15)) },
		"short secret":          func(r *SessionResponse) { r.Secret = EncodeID(make([]byte, 31)) },
		"observed without port": func(r *SessionResponse) { r.ObservedAddr = "198.51.100.7" },
		"granted zero duration": func(r *SessionResponse) { r.Granted.DurationS = 0 },
		"negative load":         func(r *SessionResponse) { r.Node.Load.Sessions = -1 },
		"negative fd limit":     func(r *SessionResponse) { r.Node.FDLimit = -1 },
		"zero ssid":             func(r *SessionResponse) { r.Stamp = &StampGrant{} },
		"stamp rate too high":   func(r *SessionResponse) { r.Granted.StampRate = MaxStampRate + 1 },
		"empty load grant":      func(r *SessionResponse) { r.Load = &LoadGrant{} },
		"load without conns":    func(r *SessionResponse) { r.Load = &LoadGrant{Bytes: 1} },
		"refused with a grant":  func(r *SessionResponse) { r.Load = &LoadGrant{Bytes: 1, Connections: 1, Refused: ErrReasonBusy} },
		"unknown refusal":       func(r *SessionResponse) { r.Load = &LoadGrant{Refused: "later"} },
		"quic port zero":        func(r *SessionResponse) { r.Load = &LoadGrant{Bytes: 1, Connections: 1, QUIC: &QUICGrant{}} },
		"quic port too high":    func(r *SessionResponse) { r.Load = &LoadGrant{Bytes: 1, Connections: 1, QUIC: &QUICGrant{Port: 65536}} },
		"refused with quic":     func(r *SessionResponse) { r.Load = &LoadGrant{Refused: ErrReasonBusy, QUIC: &QUICGrant{Port: 7444}} },
		"long congestion name": func(r *SessionResponse) {
			r.Load = &LoadGrant{Bytes: 1, Connections: 1, TCPCongestion: strings.Repeat("c", 65)}
		},
		"port rate too high":   func(r *SessionResponse) { r.Granted.PortRate = MaxPortRate + 1 },
		"ports without a rate": func(r *SessionResponse) { r.Ports = &PortsGrant{Port: 7445} },
		"ports port zero":      func(r *SessionResponse) { r.Granted.PortRate = 1; r.Ports = &PortsGrant{} },
		"excluded range reverse": func(r *SessionResponse) {
			r.Granted.PortRate = 1
			r.Ports = &PortsGrant{Port: 7445, ExcludeTCP: [][2]int{{23, 22}}}
		},
		"excluded port zero": func(r *SessionResponse) {
			r.Granted.PortRate = 1
			r.Ports = &PortsGrant{Port: 7445, ExcludeUDP: [][2]int{{0, 5}}}
		},
		"too many excluded": func(r *SessionResponse) {
			r.Granted.PortRate = 1
			r.Ports = &PortsGrant{Port: 7445, ExcludeTCP: make([][2]int, MaxPortRanges+1)}
			for i := range r.Ports.ExcludeTCP {
				r.Ports.ExcludeTCP[i] = [2]int{i + 1, i + 1}
			}
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			r := ok
			mutate(&r)
			if err := r.Validate(); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
	r := ok
	r.Granted.PortRate = 400
	r.Ports = &PortsGrant{Port: 7445, ExcludeTCP: [][2]int{{22, 22}, {7443, 7443}}, ExcludeUDP: [][2]int{{7443, 7444}}}
	if err := r.Validate(); err != nil {
		t.Errorf("ports grant rejected: %v", err)
	}
	for _, g := range []LoadGrant{{Bytes: 1 << 30, Connections: 48}, {Refused: ErrReasonQuota, RetryAfterS: 3600}} {
		r := ok
		r.Load = &g
		if err := r.Validate(); err != nil {
			t.Errorf("load %+v rejected: %v", g, err)
		}
	}
}

func TestSessionEndValidate(t *testing.T) {
	for _, tt := range []struct {
		load *LoadCounts
		ok   bool
	}{
		{nil, true},
		{&LoadCounts{Sent: 10, LagTicks: 5, LagOver: 5}, true},
		{&LoadCounts{LagTicks: 1, LagOver: 2}, false},
		{&LoadCounts{Download: map[string]SenderCounts{"download": {Sent: 10, Resent: 10}, "bidirectional": {}}}, true},
		{&LoadCounts{Download: map[string]SenderCounts{"download": {Sent: 1, Resent: 2}}}, false},
		{&LoadCounts{Download: map[string]SenderCounts{"Download": {Sent: 1}}}, false},
		{&LoadCounts{Download: map[string]SenderCounts{"": {}}}, false},
		{&LoadCounts{Download: map[string]SenderCounts{"a": {}, "b": {}, "c": {}, "d": {}, "e": {}}}, false},
	} {
		e := SessionEnd{Load: tt.load}
		if err := e.Validate(); (err == nil) != tt.ok {
			t.Errorf("load %+v: %v", tt.load, err)
		}
	}
}

// Only the certificate whose key matches the pin may complete the handshake; a
// certificate with an identical name but another key must fail.
func TestClientTLSTrustsOnlyThePinnedKey(t *testing.T) {
	node, err := NewIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	impostor, err := NewIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pin := Pin(node.Leaf)

	handshake := func(serverCert tls.Certificate) error {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		go tls.Server(s, ServerTLS(serverCert)).Handshake()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		return tls.Client(c, ClientTLS(pin)).Handshake()
	}
	if err := handshake(node); err != nil {
		t.Fatalf("handshake with the pinned node failed: %v", err)
	}
	if err := handshake(impostor); !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("handshake with another key = %v, want pin mismatch", err)
	}
}

func FuzzDecodeSessionEnd(f *testing.F) {
	f.Add(`{"node":{"version":"v","load":{"sessions":0,"connections":0,"max_connections":1,"uptime_s":1}},"load":{"sent":1,"received":2,"lag_ticks":3,"lag_over":1,"download":{"download":{"sent":9,"resent":1}}}}`)
	f.Add(`{"load":{"download":{"x":{"sent":1,"resent":2}}}}`)
	f.Fuzz(func(t *testing.T, body string) {
		var e SessionEnd
		if err := DecodeJSON(strings.NewReader(body), &e); err != nil {
			return
		}
		if l := e.Load; l != nil {
			for name, c := range l.Download {
				if !ValidPhase(name) || c.Resent > c.Sent || len(l.Download) > MaxPhases {
					t.Fatalf("accepted download counts %q %+v", name, c)
				}
			}
		}
	})
}

func FuzzDecodeSessionRequest(f *testing.F) {
	f.Add(validRequest())
	f.Add(`{}`)
	f.Add(`{"want":{"connections":1e9}}`)
	f.Fuzz(func(t *testing.T, body string) {
		var r SessionRequest
		if err := DecodeJSON(strings.NewReader(body), &r); err != nil {
			return
		}
		data, err := json.Marshal(&r)
		if err != nil {
			t.Fatal(err)
		}
		var again SessionRequest
		if err := DecodeJSON(strings.NewReader(string(data)), &again); err != nil || again != r {
			t.Fatalf("re-encoded request did not round trip: %v", err)
		}
	})
}
