package netx

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// Windows' own PMTUD_STATE values: DONT and DO are the other way round from Linux.
const (
	ipMTUDiscover    = 71 // IP_MTU_DISCOVER and IPV6_MTU_DISCOVER
	pmtudProbe       = 3  // DF set, refused only above the interface MTU
	ipv6DontFragment = 14
)

// probeMTU keeps no ICMP for TooBigs: whether Windows hands a UDP socket ICMP
// too-big messages is not established.
func probeMTU(c syscall.Conn) (bool, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return false, err
	}
	var v4, v6 error
	if cerr := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		v4 = errors.Join(windows.SetsockoptInt(h, windows.IPPROTO_IP, ipMTUDiscover, pmtudProbe),
			windows.SetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment, 1))
		v6 = errors.Join(windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipMTUDiscover, pmtudProbe),
			windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFragment, 1))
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

func tooBigVisible(string) bool { return false }
