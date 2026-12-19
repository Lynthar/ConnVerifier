package protocol

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
)

// A nat session's datagram is a NATHeaderLen-byte header signed with NATKey and,
// for the two size kinds only, zeros up to Size bytes of UDP payload. The node
// answers a request only to its source, and only on the IP that opened the session.
const (
	NATHeaderLen = 64
	NATMaxSize   = 1472 // the UDP payload of a 1500-byte IPv4 packet
)

const (
	NATMapRequest    = 1 // to any node socket; answered from that socket with NATMapReply
	NATMapReply      = 2 // Addr: the request's source as the node saw it; Via: the socket
	NATFilterRequest = 3 // to the STAMP port; the node sends NATFilterProbe from each socket
	NATFilterProbe   = 4 // Via: the socket it left from
	NATSizeProbe     = 5 // to the STAMP port, Size bytes long, sent with DF
	NATSizeAck       = 6 // Size: how long the probe arrived; MTU: its largest fragment if it came in pieces
	NATSizeRequest   = 7 // to the STAMP port: send NATSizeDown with Size bytes
	NATSizeDown      = 8 // Size bytes, sent with DF; MTU: what the node saw of ICMP toward the session
)

// Which node socket a datagram left from or arrived on (Via).
const (
	NATViaMain = 0 // the STAMP port
	NATViaPort = 1 // another port on the same address: the UDP speed-test port
	NATViaAddr = 2 // the node's alternate address
)

// NATSizeDown.MTU and NATSizeAck.MTU values besides a size.
const (
	NATMTUNone    = 0      // no ICMP too-big toward the session; the probe arrived whole
	NATMTUUnknown = 0xffff // the node cannot see ICMP; it cannot tell a fragmented probe
)

const natMagic = "CVN1"

// NATKey derives the key for a nat session's datagrams.
func NATKey(secret []byte) []byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, "CVN1 nat", 32)
	return key
}

// NATToken is what the node sends on an inbound callback, TCP and UDP alike.
func NATToken(secret []byte) [32]byte {
	key, _ := hkdf.Key(sha256.New, secret, nil, "CVN1 callback", 32)
	return [32]byte(key)
}

// NAT is one datagram of a nat session. Fields a kind does not use are zero.
type NAT struct {
	Kind byte
	Via  byte
	SSID uint16
	Seq  uint32
	Size uint16
	MTU  uint16
	Addr netip.AddrPort
}

// NATSSID identifies a nat datagram by length and magic so the receiver can look
// up its key.
func NATSSID(b []byte) (uint16, bool) {
	if len(b) < NATHeaderLen || len(b) > NATMaxSize || string(b[:4]) != natMagic {
		return 0, false
	}
	return binary.BigEndian.Uint16(b[6:8]), true
}

func natSized(kind byte) bool { return kind == NATSizeProbe || kind == NATSizeDown }

// Marshal returns the datagram signed with key. A size kind's Size must be
// NATHeaderLen to NATMaxSize.
func (p NAT) Marshal(key []byte) []byte {
	n := NATHeaderLen
	if natSized(p.Kind) {
		n = int(p.Size)
	}
	b := make([]byte, n)
	copy(b[:4], natMagic)
	b[4], b[5] = p.Kind, p.Via
	binary.BigEndian.PutUint16(b[6:8], p.SSID)
	binary.BigEndian.PutUint32(b[8:12], p.Seq)
	binary.BigEndian.PutUint16(b[12:14], p.Size)
	binary.BigEndian.PutUint16(b[14:16], p.MTU)
	if p.Addr.IsValid() {
		addr := p.Addr.Addr().As16()
		copy(b[16:32], addr[:])
		binary.BigEndian.PutUint16(b[32:34], p.Addr.Port())
	}
	copy(b[48:64], mac(b[:48], key))
	return b
}

// ParseNAT verifies the datagram under key and decodes it. Fields its kind does
// not use, the reserved bytes and the padding must be zero.
func ParseNAT(b, key []byte) (NAT, error) {
	ssid, ok := NATSSID(b)
	if !ok || !hmac.Equal(b[48:64], mac(b[:48], key)) || [14]byte(b[34:48]) != [14]byte{} {
		return NAT{}, ErrMalformed
	}
	p := NAT{
		Kind: b[4], Via: b[5], SSID: ssid,
		Seq:  binary.BigEndian.Uint32(b[8:12]),
		Size: binary.BigEndian.Uint16(b[12:14]),
		MTU:  binary.BigEndian.Uint16(b[14:16]),
	}
	hasAddr := [18]byte(b[16:34]) != [18]byte{}
	if hasAddr {
		addr := netip.AddrFrom16([16]byte(b[16:32])).Unmap()
		p.Addr = netip.AddrPortFrom(addr, binary.BigEndian.Uint16(b[32:34]))
	}
	via, size, mtu := p.Via != 0, p.Size != 0, p.MTU != 0
	switch p.Kind {
	case NATMapRequest, NATFilterRequest:
		ok = !via && !size && !mtu && !hasAddr
	case NATMapReply:
		ok = p.Via <= NATViaAddr && !size && !mtu && hasAddr
	case NATFilterProbe:
		ok = p.Via <= NATViaAddr && !size && !mtu && !hasAddr
	case NATSizeAck:
		ok = !via && p.Size >= NATHeaderLen && p.Size <= NATMaxSize && !hasAddr
	case NATSizeRequest:
		ok = !via && p.Size >= NATHeaderLen && p.Size <= NATMaxSize && !mtu && !hasAddr
	case NATSizeProbe:
		ok = !via && !mtu && !hasAddr
	case NATSizeDown:
		ok = !via && !hasAddr
	default:
		ok = false
	}
	if natSized(p.Kind) {
		ok = ok && int(p.Size) == len(b)
		for _, c := range b[NATHeaderLen:] {
			ok = ok && c == 0
		}
	} else {
		ok = ok && len(b) == NATHeaderLen
	}
	if !ok {
		return NAT{}, ErrMalformed
	}
	return p, nil
}
