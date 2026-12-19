package protocol

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestNATWire(t *testing.T) {
	key := NATKey(testSecret)
	for _, other := range [][]byte{HoldKey(testSecret), EchoKey(testSecret), StampKey(testSecret)} {
		if bytes.Equal(key, other) {
			t.Fatal("the nat key is shared with another use")
		}
	}
	addr := netip.MustParseAddrPort("192.0.2.7:51234")
	for _, want := range []NAT{
		{Kind: NATMapRequest, SSID: 9, Seq: 1},
		{Kind: NATMapReply, Via: NATViaAddr, SSID: 9, Seq: 1, Addr: addr},
		{Kind: NATMapReply, Via: NATViaPort, SSID: 9, Seq: 2, Addr: netip.MustParseAddrPort("[2001:db8::1]:40000")},
		{Kind: NATFilterRequest, SSID: 9, Seq: 3},
		{Kind: NATFilterProbe, Via: NATViaPort, SSID: 9, Seq: 3},
		{Kind: NATSizeProbe, SSID: 9, Seq: 4, Size: 1472},
		{Kind: NATSizeAck, SSID: 9, Seq: 4, Size: 1464},
		{Kind: NATSizeAck, SSID: 9, Seq: 4, Size: 1472, MTU: 1492},
		{Kind: NATSizeRequest, SSID: 9, Seq: 5, Size: 1452},
		{Kind: NATSizeDown, SSID: 9, Seq: 5, Size: 1452, MTU: 1400},
		{Kind: NATSizeDown, SSID: 9, Seq: 6, Size: NATHeaderLen, MTU: NATMTUUnknown},
	} {
		wire := want.Marshal(key)
		if ssid, ok := NATSSID(wire); !ok || ssid != want.SSID {
			t.Fatalf("NATSSID = %d, %v", ssid, ok)
		}
		got, err := ParseNAT(wire, key)
		if err != nil || got != want {
			t.Fatalf("ParseNAT(%+v) = %+v, %v", want, got, err)
		}
		if _, err := ParseNAT(wire, EchoKey(testSecret)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("kind %d verified under another key: %v", want.Kind, err)
		}
	}
}

func TestNATRefusesWhatItsKindDoesNotUse(t *testing.T) {
	key := NATKey(testSecret)
	addr := netip.MustParseAddrPort("192.0.2.7:51234")
	for _, p := range []NAT{
		{Kind: 0},
		{Kind: NATSizeDown + 1},
		{Kind: NATMapRequest, Addr: addr},
		{Kind: NATMapRequest, Via: NATViaPort},
		{Kind: NATMapReply},
		{Kind: NATMapReply, Via: NATViaAddr + 1, Addr: addr},
		{Kind: NATFilterProbe, Size: 64},
		{Kind: NATSizeAck, Size: 10},
		{Kind: NATSizeRequest, Size: NATMaxSize + 1},
		{Kind: NATSizeRequest, Size: 100, MTU: 1},
		{Kind: NATSizeProbe, Size: 100, MTU: 1},
	} {
		if _, err := ParseNAT(p.Marshal(key), key); !errors.Is(err, ErrMalformed) {
			t.Errorf("ParseNAT(%+v) = %v, want malformed", p, err)
		}
	}
	probe := NAT{Kind: NATSizeProbe, Size: 200}.Marshal(key)
	probe[150] = 1
	if _, err := ParseNAT(probe, key); !errors.Is(err, ErrMalformed) {
		t.Error("padding that is not zero was accepted")
	}
	if _, err := ParseNAT(NAT{Kind: NATSizeProbe, Size: 200}.Marshal(key)[:199], key); !errors.Is(err, ErrMalformed) {
		t.Error("a size probe shorter than its Size was accepted")
	}
	if _, ok := NATSSID(make([]byte, NATMaxSize+1)); ok {
		t.Error("NATSSID took a datagram over NATMaxSize")
	}
}
