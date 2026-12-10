package protocol

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
)

func TestHoldWire(t *testing.T) {
	key := HoldKey(testSecret)
	if bytes.Equal(key, StampKey(testSecret)) {
		t.Fatal("HOLD and STAMP share a key")
	}
	for _, want := range []Hold{
		{Kind: HoldRequest, SSID: 2, Seq: 1, IdleMs: 1000},
		{Kind: HoldAck, SSID: 0x1234, Seq: 0x11223344, IdleMs: 60000, Addr: netip.MustParseAddrPort("192.0.2.7:51234")},
		{Kind: HoldProbe, SSID: 2, Seq: 1, IdleMs: 1000, Addr: netip.MustParseAddrPort("[2001:db8::1]:51234")},
	} {
		wire := want.Marshal(key)
		if want.Kind == HoldAck {
			const ack = "4356483102001234112233440000ea60" + "00000000000000000000ffffc0000207" +
				"c8220000000000000000000000000000" + "e652f1f05ef24fe8446062908023c969"
			if hex.EncodeToString(wire[:]) != ack {
				t.Fatalf("HOLD acknowledgement on the wire: %x", wire)
			}
		}
		if ssid, ok := HoldSSID(wire[:]); !ok || ssid != want.SSID {
			t.Fatalf("HOLD SSID = %d, %v", ssid, ok)
		}
		if got, err := ParseHold(wire[:], key); err != nil || got != want {
			t.Fatalf("ParseHold = %+v, %v; want %+v", got, err, want)
		}
	}
}

func TestHoldEchoWire(t *testing.T) {
	key := EchoKey(testSecret)
	if hex.EncodeToString(key) != "641978d36b081282477d92ad94d2e0fceafc073dc037008ab8fdb151929f27bc" {
		t.Fatalf("echo key = %x", key)
	}
	for _, p := range []Hold{
		{Kind: HoldEchoRequest, SSID: 2, Seq: 7},
		{Kind: HoldEchoReply, SSID: 2, Seq: 7, Addr: netip.MustParseAddrPort("192.0.2.7:51234")},
	} {
		wire := p.Marshal(key)
		if got, err := ParseHold(wire[:], key); err != nil || got != p {
			t.Fatalf("echo round trip = %+v, %v; want %+v", got, err, p)
		}
		if _, err := ParseHold(wire[:], HoldKey(testSecret)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("echo verified with idle key: %v", err)
		}
		p.IdleMs = 1
		wire = p.Marshal(key)
		if _, err := ParseHold(wire[:], key); !errors.Is(err, ErrMalformed) {
			t.Errorf("kind %d with an idle interval: %v", p.Kind, err)
		}
	}
	bad := Hold{Kind: HoldEchoRequest}.Marshal(key)
	bad[32] = 1
	copy(bad[48:], mac(bad[:48], key))
	if _, err := ParseHold(bad[:], key); !errors.Is(err, ErrMalformed) {
		t.Errorf("echo request with a source port: %v", err)
	}
}

func TestHoldRejectsMalformed(t *testing.T) {
	key := HoldKey(testSecret)
	request := Hold{Kind: HoldRequest, SSID: 1, Seq: 2, IdleMs: 30000}.Marshal(key)
	for _, offset := range []int{0, 4, 5, 16, 32, 34, 47, 48} {
		wire := request
		wire[offset] ^= 0xff
		if offset < 48 {
			copy(wire[48:], mac(wire[:48], key))
		}
		if _, err := ParseHold(wire[:], key); !errors.Is(err, ErrMalformed) {
			t.Errorf("bad byte %d: %v", offset, err)
		}
		if _, ok := HoldSSID(wire[:]); ok != (offset != 0) {
			t.Errorf("SSID lookup on bad byte %d: %t", offset, ok)
		}
	}
	for _, wire := range [][]byte{request[:63], append(request[:], 0)} {
		if _, ok := HoldSSID(wire); ok {
			t.Errorf("SSID from %d bytes", len(wire))
		}
		if _, err := ParseHold(wire, key); !errors.Is(err, ErrMalformed) {
			t.Errorf("length %d: %v", len(wire), err)
		}
	}
}

func FuzzParseHold(f *testing.F) {
	key := HoldKey(testSecret)
	for _, p := range []Hold{
		{Kind: HoldRequest, SSID: 3, Seq: 2, IdleMs: 15000},
		{Kind: HoldProbe, SSID: 3, Addr: netip.MustParseAddrPort("192.0.2.3:6000")},
		{Kind: HoldEchoRequest, SSID: 3, Seq: 2},
		{Kind: HoldEchoReply, SSID: 3, Seq: 2, Addr: netip.MustParseAddrPort("[2001:db8::3]:6000")},
	} {
		wire := p.Marshal(key)
		f.Add(wire[:])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := ParseHold(b, key); err == nil {
			enc := p.Marshal(key)
			if !bytes.Equal(enc[:], b) {
				t.Fatalf("re-encoded %x from %x", enc, b)
			}
		}
	})
}
