package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// dontFragment sets DF on an IPv4 UDP socket: a datagram too large for the path is
// refused rather than split, so a speed test's packets are the sizes it counts.
func dontFragment(network, _ string, c syscall.RawConn) error {
	if network != "udp4" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
	}); err != nil {
		return err
	}
	return serr
}
