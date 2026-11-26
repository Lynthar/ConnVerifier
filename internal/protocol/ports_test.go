package protocol

import (
	"bytes"
	"testing"
)

var portsTestKey = PortsKey(bytes.Repeat([]byte{7}, 32))

func TestPortProbeRoundTrip(t *testing.T) {
	p := PortProbe{Port: 445, SessionID: [16]byte{1, 2, 3}, Nonce: [16]byte{9, 8, 7}}
	b := p.Marshal(portsTestKey)
	id, ok := PortProbeSession(b[:])
	if !ok || id != p.SessionID {
		t.Fatalf("session ID before authentication: %v %v", id, ok)
	}
	got, err := ParsePortProbe(b[:], portsTestKey)
	if err != nil || got != p {
		t.Fatalf("probe did not round trip: %+v %v", got, err)
	}
	if _, err := ParsePortReply(b[:], portsTestKey); err == nil {
		t.Fatal("a probe parsed as a reply")
	}
}

func TestPortReplyRoundTrip(t *testing.T) {
	for _, r := range []PortReply{
		{Type: PortTypeReply, Port: 25, SameAddr: true, Nonce: [16]byte{4}},
		{Type: PortTypeOverRate, Port: 65535, Nonce: [16]byte{5}},
	} {
		b := r.Marshal(portsTestKey)
		got, err := ParsePortReply(b[:], portsTestKey)
		if err != nil || got != r {
			t.Fatalf("reply did not round trip: %+v %v", got, err)
		}
		if _, ok := PortProbeSession(b[:]); ok {
			t.Fatal("a reply was taken for a probe")
		}
	}
}

// Every byte is covered: a change anywhere, a shorter or longer packet, or another
// key makes the packet unacceptable.
func TestPortPacketsRejectTampering(t *testing.T) {
	good := PortProbe{Port: 80, SessionID: [16]byte{1}, Nonce: [16]byte{2}}.Marshal(portsTestKey)
	for i := range good {
		b := good
		b[i] ^= 0x40
		if _, err := ParsePortProbe(b[:], portsTestKey); err == nil {
			t.Fatalf("byte %d changed and the probe still parsed", i)
		}
	}
	if _, err := ParsePortProbe(good[:PortProbeLen-1], portsTestKey); err == nil {
		t.Fatal("short probe parsed")
	}
	if _, err := ParsePortProbe(append(good[:], 0), portsTestKey); err == nil {
		t.Fatal("long probe parsed")
	}
	if _, err := ParsePortProbe(good[:], PortsKey(make([]byte, 32))); err == nil {
		t.Fatal("probe verified under another key")
	}
	if bytes.Equal(PortsKey(make([]byte, 32)), StampKey(make([]byte, 32))) {
		t.Fatal("ports and STAMP keys are the same")
	}
}

func TestPortSeenBitmap(t *testing.T) {
	m := make([]byte, PortsSeenLen/2)
	for _, p := range []uint16{0, 7, 8, 443, 65535} {
		SetPortSeen(m, p)
	}
	for p := range 65536 {
		want := p == 0 || p == 7 || p == 8 || p == 443 || p == 65535
		if PortSeen(m, uint16(p)) != want {
			t.Fatalf("port %d: seen %v, want %v", p, !want, want)
		}
	}
	if m[0] != 0x81 || m[1] != 0x80 {
		t.Fatalf("bit order: % x", m[:2])
	}
	if PortSeen(m[:10], 1) {
		t.Fatal("a short bitmap answered")
	}
}

func FuzzParsePortProbe(f *testing.F) {
	good := PortProbe{Port: 1, SessionID: [16]byte{2}, Nonce: [16]byte{3}}.Marshal(portsTestKey)
	f.Add(good[:])
	f.Add(make([]byte, PortProbeLen))
	f.Add([]byte("CVP1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := ParsePortProbe(data, portsTestKey)
		if err != nil {
			return
		}
		b := p.Marshal(portsTestKey)
		if again, err := ParsePortProbe(b[:], portsTestKey); err != nil || again != p {
			t.Fatalf("re-marshalled probe did not round trip: %v", err)
		}
	})
}

func FuzzParsePortReply(f *testing.F) {
	good := PortReply{Type: PortTypeReply, Port: 1, SameAddr: true}.Marshal(portsTestKey)
	f.Add(good[:])
	f.Add(make([]byte, PortProbeLen))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ParsePortReply(data, portsTestKey)
		if err != nil {
			return
		}
		b := r.Marshal(portsTestKey)
		if again, err := ParsePortReply(b[:], portsTestKey); err != nil || again != r {
			t.Fatalf("re-marshalled reply did not round trip: %v", err)
		}
	})
}
