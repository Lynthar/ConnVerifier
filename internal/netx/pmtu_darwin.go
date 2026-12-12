package netx

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// probeMTU sets DF for both families; macOS compares a DF datagram only with the
// interface MTU. It keeps no ICMP for TooBigs: IPv4 hands a connected socket only
// EMSGSIZE, without the MTU.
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

// tooBigVisible: XNU hands an IPv4 too-big to the connected socket as EMSGSIZE;
// what IPv6 hands a connected socket is not established.
func tooBigVisible(family string) bool { return family == "ipv4" }
