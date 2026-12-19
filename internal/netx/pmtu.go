package netx

import (
	"net"
	"net/netip"
	"syscall"
)

// TooBig is one ICMP "fragmentation needed" or "packet too big" a socket drew:
// To is where the datagram was going, MTU the next-hop MTU the router gave.
type TooBig struct {
	To  netip.AddrPort
	MTU int
}

// ProbeMTU makes every datagram c sends leave with DF at its full size, whatever
// path MTU the system has learned, so a probe larger than the path is lost or
// answered with ICMP rather than split or refused here — except IPv4 on macOS,
// which leaves without DF, so a smaller hop may split it. Where the system can say
// (Linux), it also keeps the ICMP too-big messages c draws for TooBigs; ok
// reports whether it does. A datagram larger than the interface MTU is still
// refused with EMSGSIZE.
func ProbeMTU(c syscall.Conn) (keepsICMP bool, err error) { return probeMTU(c) }

// TooBigVisible reports whether a socket connected to an address of family
// ("ipv4" or "ipv6") after ProbeMTU learns of an ICMP too-big it drew: a read or
// write fails with EMSGSIZE once. Where it does not, no ICMP is no evidence.
func TooBigVisible(family string) bool { return tooBigVisible(family) }

// TooBigs returns the ICMP too-big messages queued on c since the last call, after
// ProbeMTU said it keeps them. On Linux an unread one also fails c's next read
// with EMSGSIZE once; call TooBigs then and read again.
func TooBigs(c syscall.Conn) []TooBig { return tooBigs(c) }

// SendsDF reports whether a UDP socket of family ("ipv4" or "ipv6") after ProbeMTU
// sends with DF. IPv4 on macOS does not, so a hop with a smaller MTU splits its
// datagrams and only the receiver can tell (KeepFragSizes).
func SendsDF(family string) bool { return sendsDF(family) }

// KeepFragSizes has the system report, for each datagram ReadFrag reads from c that
// arrived in fragments, the size of its largest fragment. It reports whether it
// will (Linux 4.10 and later).
func KeepFragSizes(c syscall.Conn) bool { return keepFragSizes(c) }

// ReadFrag reads one datagram from pc as ReadFrom does. frag is the size of its
// largest fragment, with IP header, when it arrived in pieces, 0 when it arrived
// whole, and -1 when pc cannot tell; it is only meaningful after KeepFragSizes.
func ReadFrag(pc net.PacketConn, b []byte) (n int, from net.Addr, frag int, err error) {
	return readFrag(pc, b)
}

// SaveSYN has the kernel keep the SYN of each connection l accepts, for SYNMSS.
// It reports whether it can (Linux 4.3 and later). Each kept SYN holds about a
// hundred bytes until its connection closes or SYNMSS reads it.
func SaveSYN(l net.Listener) bool { return saveSYN(l) }

// SYNMSS returns the MSS option of c's SYN as it arrived here, after anything on
// the path rewrote it, when SaveSYN kept it; a SYN cookie keeps none. It can be
// read once per connection.
func SYNMSS(c net.Conn) (int, bool) { return synMSS(c) }

// mssOption finds the MSS option in a saved SYN: the IP header, then the TCP
// header with its options.
func mssOption(b []byte) (int, bool) {
	if len(b) < 1 {
		return 0, false
	}
	var ipLen int
	switch {
	case b[0]>>4 == 4 && len(b) >= 20 && b[9] == syscall.IPPROTO_TCP:
		ipLen = int(b[0]&0x0f) * 4
	case b[0]>>4 == 6 && len(b) >= 40 && b[6] == syscall.IPPROTO_TCP:
		ipLen = 40
	default:
		return 0, false // an IPv6 extension header ahead of TCP is not looked through
	}
	if len(b) < ipLen+20 {
		return 0, false
	}
	tcp := b[ipLen:]
	end := int(tcp[12]>>4) * 4
	if end < 20 || end > len(tcp) {
		return 0, false
	}
	for opt := tcp[20:end]; len(opt) > 0; {
		switch kind := opt[0]; {
		case kind == 0:
			return 0, false
		case kind == 1:
			opt = opt[1:]
		case len(opt) < 2 || int(opt[1]) < 2 || int(opt[1]) > len(opt):
			return 0, false
		case kind == 2 && opt[1] == 4:
			return int(opt[2])<<8 | int(opt[3]), true
		default:
			opt = opt[opt[1]:]
		}
	}
	return 0, false
}
