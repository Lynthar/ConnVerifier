package netx

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// probeMTU sets IP_DONTFRAG and IPV6_DONTFRAG: macOS then refuses only datagrams
// above the interface MTU, but IPv4 ones leave without DF (macOS 26, SIP on), so
// a smaller hop splits them instead of answering. It keeps no ICMP for TooBigs.
func probeMTU(c syscall.Conn) (bool, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return false, err
	}
	var v4, v6 error
	if cerr := raw.Control(func(fd uintptr) {
		v4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
		v6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
	}); cerr != nil {
		return false, cerr
	}
	if v4 != nil && v6 != nil {
		return false, errors.Join(v4, v6)
	}
	return false, nil
}

func tooBigs(syscall.Conn) []TooBig { return nil }

func saveSYN(net.Listener) bool { return false }

func synMSS(net.Conn) (int, bool) { return 0, false }

// tooBigVisible: an IPv4 probe leaves without DF, so no too-big comes back for it;
// what IPv6 hands a connected socket is not established.
func tooBigVisible(string) bool { return false }
