package netx

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// probeMTU sets IP_MTU_DISCOVER to PROBE at both levels, as a dual-stack socket
// sends either family. It keeps no ICMP for TooBigs: whether Windows hands a UDP
// socket ICMP too-big messages is not established.
func probeMTU(c syscall.Conn) (bool, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return false, err
	}
	var v4, v6 error
	if cerr := raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		v4 = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipMTUDiscover, pmtudProbe)
		v6 = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipMTUDiscover, pmtudProbe)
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
