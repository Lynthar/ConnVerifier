package protocol

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// HoldLen is the size of every HOLD datagram on the STAMP port.
const HoldLen = 64

const (
	HoldRequest     = 1
	HoldAck         = 2
	HoldProbe       = 3
	HoldEchoRequest = 4
	HoldEchoReply   = 5
)

const holdMagic = "CVH1"

// HoldKey derives the session's HOLD key, separate from its STAMP key.
func HoldKey(secret []byte) []byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, "CVH1 hold", 32)
	return key
}

// EchoKey derives the key for a udp-capacity session's echo requests and replies.
func EchoKey(secret []byte) []byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, "CVH1 echo", 32)
	return key
}

// Hold measures one UDP mapping. Addr is the source seen by the node, absent in a request.
type Hold struct {
	Kind   byte
	SSID   uint16
	Seq    uint32
	IdleMs uint32
	Addr   netip.AddrPort
}

// HoldSSID identifies a HOLD by length and magic so the receiver can look up its key.
func HoldSSID(b []byte) (uint16, bool) {
	if len(b) != HoldLen || string(b[:4]) != holdMagic {
		return 0, false
	}
	return binary.BigEndian.Uint16(b[6:8]), true
}

// Marshal returns the datagram signed with key.
func (p Hold) Marshal(key []byte) [HoldLen]byte {
	var b [HoldLen]byte
	copy(b[:4], holdMagic)
	b[4] = p.Kind
	binary.BigEndian.PutUint16(b[6:8], p.SSID)
	binary.BigEndian.PutUint32(b[8:12], p.Seq)
	binary.BigEndian.PutUint32(b[12:16], p.IdleMs)
	if p.Kind != HoldRequest && p.Kind != HoldEchoRequest {
		addr := p.Addr.Addr().As16()
		copy(b[16:32], addr[:])
		binary.BigEndian.PutUint16(b[32:34], p.Addr.Port())
	}
	copy(b[48:], mac(b[:48], key))
	return b
}

// ParseHold verifies the datagram under key and decodes it.
func ParseHold(b, key []byte) (Hold, error) {
	ssid, ok := HoldSSID(b)
	if !ok || b[4] < HoldRequest || b[4] > HoldEchoReply || b[5] != 0 ||
		[14]byte(b[34:48]) != [14]byte{} || !hmac.Equal(b[48:], mac(b[:48], key)) {
		return Hold{}, ErrMalformed
	}
	p := Hold{Kind: b[4], SSID: ssid, Seq: binary.BigEndian.Uint32(b[8:12]), IdleMs: binary.BigEndian.Uint32(b[12:16])}
	if (p.Kind == HoldEchoRequest || p.Kind == HoldEchoReply) && p.IdleMs != 0 {
		return Hold{}, ErrMalformed
	}
	if p.Kind == HoldRequest || p.Kind == HoldEchoRequest {
		if [18]byte(b[16:34]) != [18]byte{} {
			return Hold{}, ErrMalformed
		}
	} else {
		addr := netip.AddrFrom16([16]byte(b[16:32])).Unmap()
		p.Addr = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(b[32:34]))
	}
	return p, nil
}
