package netx

import (
	"syscall"

	"golang.org/x/sys/windows"
)

const ipDontFragment = 14 // IP_DONTFRAGMENT, not in x/sys/windows

// dontFragment sets DF on an IPv4 UDP socket: a datagram too large for the path is
// refused rather than split, so a speed test's packets are the sizes it counts.
func dontFragment(network, _ string, c syscall.RawConn) error {
	if network != "udp4" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipDontFragment, 1)
	}); err != nil {
		return err
	}
	return serr
}
