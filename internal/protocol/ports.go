package protocol

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// A port probe asks the node whether a probe sent to one of its ports arrives:
// the client sends PortProbeLen bytes over TCP or in one UDP datagram, and the
// node answers with as many. Both are authenticated under the session's ports key.
const PortProbeLen = 56

// Port probe types.
const (
	PortTypeProbe    = 0x01
	PortTypeReply    = 0x02
	PortTypeOverRate = 0x03 // the node refused it for exceeding the granted rate
)

const (
	portMagic     = "CVP1"
	portVersion   = 1
	portOffType   = 5
	portOffPort   = 6
	portOffFlags  = 8
	portOffID     = 8 // the probe's session ID; a reply has its flags here
	portOffNonce  = 24
	portOffMAC    = 40
	portMACLen    = 16
	portsKeyInfo  = "connverifier ports v1"
	portFlagSame  = 0x01
	portsSeenBits = 65536
)

// PortsSeenLen is the length of the node's record of a session's UDP probes: two
// bitmaps of 65536 bits, those that came from the session's source address and
// those that came from another. Port p is bit 0x80>>(p%8) of byte p/8.
const PortsSeenLen = 2 * portsSeenBits / 8

// ErrPortAuth means a port probe or reply has the wrong length, magic, version or
// type, or its MAC does not verify; such packets are dropped unanswered.
var ErrPortAuth = errors.New("ports: packet length, header or MAC invalid")

// PortsKey derives a session's port-probe key from its secret, distinct from the
// STAMP key and every other use of the secret.
func PortsKey(secret []byte) []byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, portsKeyInfo, 32)
	return key
}

// PortProbe is what the client sends to one port: Port is where it sent it, so the
// node can tell where a UDP probe was going after a redirect rewrote that.
type PortProbe struct {
	Port      uint16
	SessionID [16]byte
	Nonce     [16]byte
}

// PortReply answers one probe. Port is the destination port the node saw: the
// original one for TCP, the probe's own for UDP. SameAddr reports whether the
// probe came from the address the session was opened from.
type PortReply struct {
	Type     byte // PortTypeReply or PortTypeOverRate
	Port     uint16
	SameAddr bool
	Nonce    [16]byte
}

// Marshal returns the probe signed with key.
func (p PortProbe) Marshal(key []byte) [PortProbeLen]byte {
	b := portHeader(PortTypeProbe, p.Port)
	copy(b[portOffID:], p.SessionID[:])
	copy(b[portOffNonce:], p.Nonce[:])
	portSign(&b, key)
	return b
}

// PortProbeSession returns the session ID of a probe-shaped packet before any
// authentication, so the node can find the key.
func PortProbeSession(b []byte) ([16]byte, bool) {
	var id [16]byte
	if !portShape(b, PortTypeProbe) {
		return id, false
	}
	copy(id[:], b[portOffID:])
	return id, true
}

// ParsePortProbe verifies b under key and decodes it.
func ParsePortProbe(b, key []byte) (PortProbe, error) {
	if !portShape(b, PortTypeProbe) || !portVerify(b, key) {
		return PortProbe{}, ErrPortAuth
	}
	p := PortProbe{Port: binary.BigEndian.Uint16(b[portOffPort:])}
	copy(p.SessionID[:], b[portOffID:])
	copy(p.Nonce[:], b[portOffNonce:])
	return p, nil
}

// Marshal returns the reply signed with key.
func (r PortReply) Marshal(key []byte) [PortProbeLen]byte {
	b := portHeader(r.Type, r.Port)
	if r.SameAddr {
		b[portOffFlags] = portFlagSame
	}
	copy(b[portOffNonce:], r.Nonce[:])
	portSign(&b, key)
	return b
}

// ParsePortReply verifies b under key and decodes it.
func ParsePortReply(b, key []byte) (PortReply, error) {
	if !(portShape(b, PortTypeReply) || portShape(b, PortTypeOverRate)) || !portVerify(b, key) {
		return PortReply{}, ErrPortAuth
	}
	r := PortReply{
		Type:     b[portOffType],
		Port:     binary.BigEndian.Uint16(b[portOffPort:]),
		SameAddr: b[portOffFlags]&portFlagSame != 0,
	}
	copy(r.Nonce[:], b[portOffNonce:])
	return r, nil
}

// PortSeen reports whether port p is set in one of PortsSeen's bitmaps.
func PortSeen(bitmap []byte, p uint16) bool {
	return len(bitmap) == portsSeenBits/8 && bitmap[p/8]&(0x80>>(p%8)) != 0
}

// SetPortSeen sets port p in bitmap, which must hold 65536 bits.
func SetPortSeen(bitmap []byte, p uint16) { bitmap[p/8] |= 0x80 >> (p % 8) }

func portHeader(typ byte, port uint16) [PortProbeLen]byte {
	var b [PortProbeLen]byte
	copy(b[:], portMagic)
	b[4] = portVersion
	b[portOffType] = typ
	binary.BigEndian.PutUint16(b[portOffPort:], port)
	return b
}

func portShape(b []byte, typ byte) bool {
	return len(b) == PortProbeLen && string(b[:4]) == portMagic && b[4] == portVersion && b[portOffType] == typ
}

func portSign(b *[PortProbeLen]byte, key []byte) {
	copy(b[portOffMAC:], portMAC(b[:portOffMAC], key))
}

func portVerify(b, key []byte) bool {
	return hmac.Equal(b[portOffMAC:], portMAC(b[:portOffMAC], key))
}

func portMAC(data, key []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)[:portMACLen]
}
